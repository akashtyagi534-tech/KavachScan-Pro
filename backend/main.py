import hashlib
import io
import json
import os
import secrets
import sqlite3
import uuid
from datetime import datetime
from typing import Optional

import httpx
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel

from scanner.apk_obb_analyzer import analyze_archive_bundle_detailed
from scanner.defense_generator import (
    build_client_poc_blueprint,
    build_exploit_chain_storyboard,
    build_fix_pack_zip,
    build_trust_seal_payload,
    create_github_auto_heal_pr,
    generate_audit_certificate_pdf,
    generate_client_review_pdf,
    generate_dual_mode_pdf,
    retest_poc_routes,
)
from scanner.enterprise_modules import (
    analyze_apk_trust,
    analyze_attack_surface_risk_signals,
    build_evidence_snapshots,
    build_fix_priority_list,
    build_scan_comparison,
)
from scanner.eof_analyzer import analyze_eof, extract_file_metadata
from scanner.pentest_lab import (
    TOOLS_CATALOG,
    inspect_live_packet_stream,
    inspect_qr_or_phishing_url,
    run_batch_war_room,
    run_breach_exposure_radar,
    run_clone_sentinel,
    run_pentest_tool,
    run_waf_header_analysis,
)
from scanner.voice_ai import (
    generate_copilot_reply,
    process_voice_question,
    synthesize_indian_male_voice,
    test_ai_slots,
)
from scanner.web_auditor import audit_website_detailed, inspect_tls_cert, normalize_url

app = FastAPI(title="KavachScan Pro Max Cyber-Audit & Defense API", version="3.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = os.environ.get("DB_PATH", "kavachscan.db")
ADMIN_PIN = os.environ.get("ADMIN_PIN", "").strip()


def verify_admin_pin(pin: str):
    if not ADMIN_PIN or not pin or pin.strip() != ADMIN_PIN:
        raise HTTPException(status_code=401, detail="Invalid or unconfigured Master Admin PIN")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str):
    cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db():
    conn = get_db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        mobile TEXT UNIQUE NOT NULL,
        email TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        vulnerable_scans_count INTEGER DEFAULT 0,
        daily_scans_used INTEGER DEFAULT 0,
        last_scan_date TEXT DEFAULT '',
        is_vip INTEGER DEFAULT 0,
        vip_key_used TEXT DEFAULT '',
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS red_alert_scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_name TEXT NOT NULL,
        user_mobile TEXT NOT NULL,
        user_email TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_name TEXT NOT NULL,
        security_score INTEGER NOT NULL,
        critical_count INTEGER NOT NULL,
        high_count INTEGER NOT NULL,
        medium_count INTEGER NOT NULL,
        low_count INTEGER NOT NULL,
        findings_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS admin_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        active_ai_model TEXT DEFAULT 'gemini-2.5-flash',
        custom_ai_endpoint TEXT DEFAULT '',
        failover_enabled INTEGER DEFAULT 1,
        daily_free_scans INTEGER DEFAULT 5,
        vip_paywall_enabled INTEGER DEFAULT 0,
        telegram_chat_id TEXT DEFAULT '',
        watchdog_enabled INTEGER DEFAULT 1,
        watchdog_targets_json TEXT DEFAULT '["https://example.com"]',
        vip_license_keys_json TEXT DEFAULT '[]',
        primary_ai_key TEXT DEFAULT '',
        backup_ai_key_2 TEXT DEFAULT '',
        backup_ai_key_3 TEXT DEFAULT '',
        emergency_lockdown INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS handover_trackers (
        share_id TEXT PRIMARY KEY,
        pin_hash TEXT NOT NULL,
        target_name TEXT NOT NULL,
        target_type TEXT NOT NULL,
        findings_json TEXT NOT NULL,
        fixed_indices_json TEXT NOT NULL DEFAULT '[]',
        security_score INTEGER NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_name TEXT NOT NULL,
        target_type TEXT NOT NULL,
        security_score INTEGER NOT NULL,
        findings_json TEXT NOT NULL,
        fixed_indices_json TEXT NOT NULL DEFAULT '[]',
        evidence_json TEXT NOT NULL DEFAULT '[]',
        xray_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS tracked_websites (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_name TEXT NOT NULL,
        domain_url TEXT NOT NULL,
        contact_note TEXT DEFAULT '',
        last_score INTEGER DEFAULT 100,
        previous_score INTEGER DEFAULT 100,
        ssl_not_after TEXT DEFAULT '',
        uptime_ok INTEGER DEFAULT 1,
        status_badge TEXT DEFAULT 'Healthy',
        new_risks_count INTEGER DEFAULT 0,
        clone_domains_count INTEGER DEFAULT 0,
        last_findings_json TEXT DEFAULT '[]',
        last_checked_at TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS agency_branding (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        agency_name TEXT DEFAULT 'KavachScan Cyber Consultancy',
        agency_contact TEXT DEFAULT 'security@kavachscan.pro',
        agency_tagline TEXT DEFAULT 'Authorized App & Web Security Review',
        logo_initials TEXT DEFAULT 'KS'
    );
    INSERT OR IGNORE INTO agency_branding (id) VALUES (1);
    INSERT OR IGNORE INTO admin_config (id, active_ai_model, failover_enabled, daily_free_scans, vip_paywall_enabled)
    VALUES (1, 'gemini-2.5-flash', 1, 5, 0);
    """)
    # Safe additive migrations for pre-existing DBs
    _ensure_column(conn, "users", "vip_key_used", "TEXT DEFAULT ''")
    _ensure_column(conn, "users", "scan_credits", "INTEGER DEFAULT 25")
    _ensure_column(conn, "admin_config", "telegram_chat_id", "TEXT DEFAULT ''")
    _ensure_column(conn, "admin_config", "watchdog_enabled", "INTEGER DEFAULT 1")
    _ensure_column(conn, "admin_config", "watchdog_targets_json", "TEXT DEFAULT '[\"https://example.com\"]'")
    _ensure_column(conn, "admin_config", "vip_license_keys_json", "TEXT DEFAULT '[]'")
    _ensure_column(conn, "admin_config", "primary_ai_key", "TEXT DEFAULT ''")
    _ensure_column(conn, "admin_config", "backup_ai_key_2", "TEXT DEFAULT ''")
    _ensure_column(conn, "admin_config", "backup_ai_key_3", "TEXT DEFAULT ''")
    _ensure_column(conn, "admin_config", "emergency_lockdown", "INTEGER DEFAULT 0")
    conn.commit()
    conn.close()


init_db()


# =============================================================================
# PYDANTIC MODELS
# =============================================================================
class AuthPayload(BaseModel):
    full_name: str = ""
    mobile: str
    email: str = ""
    password: str


class VipRedeemPayload(BaseModel):
    mobile: str
    license_key: str


class WebScanPayload(BaseModel):
    url: str
    user_name: str = "Kavach Auditor"
    user_mobile: str = "9876543210"
    user_email: str = "user@kavachscan.pro"
    authorized: bool = True
    auth_headers: dict[str, str] = {}
    bearer_token: str = ""
    session_cookie: str = ""


class TrackerWatchPayload(BaseModel):
    client_name: str
    url: str
    contact_note: str = ""


class PacketStreamPayload(BaseModel):
    url: str
    method: str = "GET"
    auth_headers: dict[str, str] = {}


class BillingVerifyPayload(BaseModel):
    mobile: str
    payment_ref: str
    plan: str = "PRO_50"


class AgencyBrandingPayload(BaseModel):
    agency_name: str = "KavachScan Cyber Consultancy"
    agency_contact: str = "security@kavachscan.pro"
    agency_tagline: str = "Authorized App & Web Security Review"
    logo_initials: str = "KS"


class ClientReviewPdfPayload(BaseModel):
    target_name: str
    target_type: str = "APK / Website"
    security_score: int = 100
    trust_score: int = 100
    banking_upi_verdict: str = "Safe"
    estimated_inr_risk: str = "INR 2 Lakh - 6 Lakh"
    findings: list[dict] = []
    agency_name: str = ""
    agency_contact: str = ""
    agency_tagline: str = ""


class AdminPinPayload(BaseModel):
    pin: str
    model: str = "gemini-2.5-flash"


class AdminLockdownPayload(BaseModel):
    pin: str
    enabled: bool


class AdminConfigPayload(BaseModel):
    pin: str = ""
    active_ai_model: str = "gemini-2.5-flash"
    custom_ai_endpoint: str = ""
    failover_enabled: bool = True
    daily_free_scans: int = 5
    vip_paywall_enabled: bool = False
    telegram_chat_id: str = ""
    watchdog_enabled: bool = True
    watchdog_targets: list[str] = ["https://example.com"]
    primary_ai_key: str = ""
    backup_ai_key_2: str = ""
    backup_ai_key_3: str = ""
    emergency_lockdown: Optional[bool] = None


class AiAdvisorPayload(BaseModel):
    target_name: str = "Active Target"
    target_type: str = "Website / API"
    security_score: int = 94
    findings: list[dict] = []
    question: str = ""
    pitch_mode: bool = False


class ChatCopilotPayload(BaseModel):
    question: str
    target_name: str = "Active Target"
    target_type: str = "Website / API"
    security_score: int = 94
    findings: list[dict] = []
    xray_modules: dict = {}
    pitch_mode: bool = False
    user_name: str = ""
    user_mobile: str = ""
    user_email: str = ""


class TtsPayload(BaseModel):
    text: str
    voice: str = "Charon"


class VoiceAskJsonPayload(BaseModel):
    transcript: str = ""
    audio_base64: str = ""
    mime_type: str = "audio/wav"
    target_name: str = "Active Target"
    target_type: str = "Website / API"
    security_score: int = 94
    findings: list[dict] = []
    xray_modules: dict = {}
    pitch_mode: bool = False


class PocPayload(BaseModel):
    target_name: str
    target_type: str = "Website / API"
    findings: list[dict] = []
    xray_modules: dict = {}
    authorized: bool = True


class PocRetestPayload(BaseModel):
    routes: list[str] = []


class RepeaterPayload(BaseModel):
    url: str
    method: str = "GET"
    headers: dict[str, str] = {}


class ToolRunPayload(BaseModel):
    target: str = ""
    code_input: str = ""
    method: str = "GET"
    headers: dict[str, str] = {}


class AutoHealPrPayload(BaseModel):
    repo_url: str
    github_token: str
    target_name: str = ""
    findings: list[dict] = []
    authorized: bool = False


class TargetPayload(BaseModel):
    target: str


class BatchWarRoomPayload(BaseModel):
    urls: list[str]


class HandoverCreatePayload(BaseModel):
    pin: str
    target_name: str
    target_type: str = "Website / APK"
    findings: list[dict] = []
    security_score: int = 100


class HandoverTogglePayload(BaseModel):
    pin: str
    finding_index: int


class CertificatePayload(BaseModel):
    target_name: str
    target_type: str = "Website / APK"
    security_score: int = 100
    auditor_name: str = "KavachScan Pro Max"
    findings: list[dict] = []


# =============================================================================
# HELPERS: AUTH, CONFIG, KEY SLOTS, TELEGRAM, LOCKDOWN
# =============================================================================
def hash_pw(pw: str) -> str:
    return hashlib.sha256(pw.strip().encode()).hexdigest()


def normalize_mobile(m: str) -> str:
    digits = "".join(ch for ch in m if ch.isdigit())
    return digits[-10:] if len(digits) >= 10 else digits


def _get_cfg_row() -> dict:
    conn = get_db()
    row = conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()
    conn.close()
    return dict(row) if row else {}


def check_not_locked_down():
    cfg = _get_cfg_row()
    if cfg.get("emergency_lockdown") == 1:
        raise HTTPException(
            status_code=503,
            detail="Emergency Under-Attack Lockdown is ACTIVE. Scanning paused by Master Admin.",
        )


def get_server_ai_keys() -> list[tuple[int, str]]:
    cfg = _get_cfg_row()
    slot_specs = [
        (1, "primary_ai_key", "GEMINI_API_KEY"),
        (2, "backup_ai_key_2", "GEMINI_BACKUP_KEY_2"),
        (3, "backup_ai_key_3", "GEMINI_BACKUP_KEY_3"),
    ]
    keys: list[tuple[int, str]] = []
    for idx, db_col, env_var in slot_specs:
        val = (cfg.get(db_col) or "").strip() or os.environ.get(env_var, "").strip()
        if val:
            keys.append((idx, val))
    return keys


def get_masked_key_slots() -> list[dict]:
    cfg = _get_cfg_row()
    slot_specs = [
        (1, "Primary Key Slot 1", "primary_ai_key", "GEMINI_API_KEY"),
        (2, "Backup Failover Key 2", "backup_ai_key_2", "GEMINI_BACKUP_KEY_2"),
        (3, "Backup Failover Key 3", "backup_ai_key_3", "GEMINI_BACKUP_KEY_3"),
    ]
    slots = []
    for idx, label, db_col, env_var in slot_specs:
        db_val = (cfg.get(db_col) or "").strip()
        env_val = os.environ.get(env_var, "").strip()
        raw = db_val or env_val
        if raw:
            tail = raw[-4:] if len(raw) >= 4 else "****"
            src = "Admin DB" if db_val else "Server Env"
            masked = f"••••••••••••{tail} ({src})"
        else:
            masked = "Not Configured"
        slots.append({"slot": idx, "name": label, "masked": masked, "active": bool(raw)})
    return slots


async def push_telegram_alert(text: str):
    bot_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    cfg = _get_cfg_row()
    chat_id = (cfg.get("telegram_chat_id") or os.environ.get("TELEGRAM_CHAT_ID", "")).strip()
    if not bot_token or not chat_id:
        return False
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.post(
                f"https://api.telegram.org/bot{bot_token}/sendMessage",
                json={"chat_id": chat_id, "text": text[:3900]},
            )
            return r.status_code == 200
    except Exception:
        return False


def check_and_increment_quota(mobile: str):
    mob = normalize_mobile(mobile)
    today = datetime.utcnow().strftime("%Y-%m-%d")
    conn = get_db()
    cfg = conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()
    user = conn.execute("SELECT * FROM users WHERE mobile = ?", (mob,)).fetchone()
    if not user or not cfg:
        conn.close()
        return
    used = user["daily_scans_used"] if user["last_scan_date"] == today else 0
    if cfg["vip_paywall_enabled"] == 1 and user["is_vip"] == 0 and used >= cfg["daily_free_scans"]:
        conn.close()
        raise HTTPException(status_code=429, detail=f"Daily free scan quota ({cfg['daily_free_scans']}) reached. Redeem a VIP Key.")
    conn.execute("UPDATE users SET daily_scans_used = ?, last_scan_date = ? WHERE mobile = ?", (used + 1, today, mob))
    conn.commit()
    conn.close()


def calculate_score(findings: list[dict]) -> tuple[int, dict]:
    crit = sum(1 for f in findings if f.get("severity") == "Critical")
    high = sum(1 for f in findings if f.get("severity") == "High")
    med = sum(1 for f in findings if f.get("severity") == "Medium")
    low = sum(1 for f in findings if f.get("severity") == "Low")
    total = crit + high + med + low
    score = max(0, 100 - (crit * 30 + high * 20 + med * 10 + low * 5))
    return score, {"critical": crit, "high": high, "medium": med, "low": low, "total": total}


def evaluate_and_record(
    user_name: str,
    user_mobile: str,
    user_email: str,
    target_type: str,
    target_name: str,
    findings: list[dict],
    xray_modules: dict | None = None,
) -> dict:
    score, summary = calculate_score(findings)
    total_bugs = summary["total"]
    evidence_snapshots = build_evidence_snapshots(target_name, findings, xray_modules)

    conn = get_db()
    cur = conn.execute(
        """INSERT INTO scan_history
           (target_name, target_type, security_score, findings_json, fixed_indices_json, evidence_json, xray_json, created_at)
           VALUES (?, ?, ?, ?, '[]', ?, ?, ?)""",
        (
            target_name,
            target_type,
            score,
            json.dumps(findings, ensure_ascii=False),
            json.dumps(evidence_snapshots, ensure_ascii=False),
            json.dumps(xray_modules or {}, ensure_ascii=False),
            datetime.utcnow().isoformat(),
        ),
    )
    scan_id = cur.lastrowid

    pushed_to_admin = False
    if total_bugs > 0:
        pushed_to_admin = True
        conn.execute(
            """INSERT INTO red_alert_scans
               (user_name, user_mobile, user_email, target_type, target_name, security_score,
                critical_count, high_count, medium_count, low_count, findings_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                user_name,
                normalize_mobile(user_mobile),
                user_email,
                target_type,
                target_name,
                score,
                summary["critical"],
                summary["high"],
                summary["medium"],
                summary["low"],
                json.dumps(findings, ensure_ascii=False),
                datetime.utcnow().isoformat(),
            ),
        )
        conn.execute(
            "UPDATE users SET vulnerable_scans_count = vulnerable_scans_count + 1 WHERE mobile = ?",
            (normalize_mobile(user_mobile),),
        )
    conn.commit()
    conn.close()

    resp = {
        "scan_id": scan_id,
        "target_type": target_type,
        "target_name": target_name,
        "security_score": score,
        "is_100_percent_safe": total_bugs == 0,
        "red_alert_triggered": pushed_to_admin,
        "summary": summary,
        "findings": findings,
        "evidence_snapshots": evidence_snapshots,
    }
    if xray_modules is not None:
        resp["xray_modules"] = xray_modules
    return resp


# =============================================================================
# HEALTH & AUTH ROUTES
# =============================================================================
@app.get("/")
@app.get("/api/health")
def health():
    cfg = _get_cfg_row()
    return {
        "status": "lockdown" if cfg.get("emergency_lockdown") == 1 else "online",
        "service": "KavachScan Pro Max",
        "version": "3.2.0",
        "tools_available": len(TOOLS_CATALOG),
        "timestamp": datetime.utcnow().isoformat(),
    }


@app.get("/api/app/live-config")
def app_live_config():
    """OTA Live Config & Dynamic Security Rule Sync (no APK reinstall needed)."""
    cfg = _get_cfg_row()
    return {
        "ok": True,
        "schema_version": 2,
        "synced_at": datetime.utcnow().isoformat(),
        "active_ai_model": cfg.get("active_ai_model") or "gemini-2.5-flash",
        "emergency_lockdown": cfg.get("emergency_lockdown", 0) == 1,
        "voice_profile": {
            "locale": "hi-IN",
            "neural_voice": "hi-IN-MadhurNeural",
            "pitch": 0.95,
            "speech_rate": 0.48,
        },
        "feature_flags": {
            "two_way_voice_copilot": True,
            "client_poc_sandbox": True,
            "enterprise_modules_6": True,
            "ultra_features_10": True,
            "tools_50_lab": True,
            "ota_auto_updater": True,
        },
        "dynamic_rules": [
            {"id": "CHK-01", "name": "Exposed .env & .git Config Check", "severity": "Critical", "enabled": True},
            {"id": "CHK-02", "name": "Server-Side JWT & Master Admin RBAC Guard", "severity": "Critical", "enabled": True},
            {"id": "CHK-03", "name": "Wildcard CORS & Origin-Reflection Probe", "severity": "Medium", "enabled": True},
            {"id": "CHK-04", "name": "HSTS, CSP, X-Frame & nosniff Headers", "severity": "Low", "enabled": True},
            {"id": "CHK-05", "name": "APK Debuggable, allowBackup & Exported Audit", "severity": "High", "enabled": True},
            {"id": "CHK-06", "name": "APK/OBB Post-EOF Overlay & Entropy Guard", "severity": "Critical", "enabled": True},
            {"id": "CHK-07", "name": "Firebase RTDB & Supabase RLS Rules Check", "severity": "High", "enabled": True},
            {"id": "CHK-08", "name": "Payment Webhook HMAC-SHA256 Verification", "severity": "Critical", "enabled": True},
        ],
        "tools_count": len(TOOLS_CATALOG),
        "tools_catalog": TOOLS_CATALOG,
    }


@app.get("/api/app/latest-release")
async def app_latest_release():
    """Check latest GitHub Release APKs for 1-Click In-App Self-Updater."""
    env_ver = os.environ.get("APP_LATEST_VERSION", "").strip()
    env_client = os.environ.get("CLIENT_APK_URL", "").strip()
    env_admin = os.environ.get("ADMIN_APK_URL", "").strip()

    latest_version = env_ver or "3.1.0"
    release_notes = "Waveform Voice Copilot UI, Gemini Peer Conversational AI & Live OTA Updater."
    client_url = env_client
    admin_url = env_admin
    release_html = "https://github.com/akashtyagi534-tech/KavachScan-Pro/releases"

    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            r = await client.get(
                "https://api.github.com/repos/akashtyagi534-tech/KavachScan-Pro/releases/latest",
                headers={"User-Agent": "KavachScan-OTA-Checker"},
            )
            if r.status_code == 200:
                rel = r.json()
                tag = str(rel.get("tag_name") or "").lstrip("vV")
                if tag:
                    latest_version = tag
                if rel.get("body"):
                    release_notes = str(rel["body"])[:600]
                if rel.get("html_url"):
                    release_html = str(rel["html_url"])
                for asset in rel.get("assets") or []:
                    aname = str(asset.get("name") or "").lower()
                    durl = str(asset.get("browser_download_url") or "")
                    if "client" in aname and aname.endswith(".apk") and not client_url:
                        client_url = durl
                    elif "admin" in aname and aname.endswith(".apk") and not admin_url:
                        admin_url = durl
    except Exception:
        pass

    return {
        "ok": True,
        "latest_version": latest_version,
        "client_apk_url": client_url,
        "admin_apk_url": admin_url,
        "release_notes": release_notes,
        "release_page_url": release_html,
        "checked_at": datetime.utcnow().isoformat(),
    }


@app.post("/api/auth/register")
def register(payload: AuthPayload):
    mob = normalize_mobile(payload.mobile)
    if len(mob) < 10:
        raise HTTPException(status_code=400, detail="Valid 10-digit mobile number required")
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (full_name, mobile, email, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            (payload.full_name.strip() or "Kavach Auditor", mob, payload.email.strip(), hash_pw(payload.password), datetime.utcnow().isoformat()),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="Mobile number already registered")
    conn.close()
    return {"ok": True, "user": {"full_name": payload.full_name.strip() or "Kavach Auditor", "mobile": mob, "email": payload.email.strip(), "is_vip": False}}


@app.post("/api/auth/login")
def login(payload: AuthPayload):
    mob = normalize_mobile(payload.mobile)
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE mobile = ?", (mob,)).fetchone()
    conn.close()
    if not row or row["password_hash"] != hash_pw(payload.password):
        raise HTTPException(status_code=401, detail="Invalid mobile number or password")
    return {
        "ok": True,
        "user": {
            "full_name": row["full_name"],
            "mobile": row["mobile"],
            "email": row["email"],
            "is_vip": bool(row["is_vip"]),
        },
    }


@app.post("/api/auth/redeem-vip")
def redeem_vip(payload: VipRedeemPayload):
    mob = normalize_mobile(payload.mobile)
    key_in = payload.license_key.strip().upper()
    conn = get_db()
    cfg = conn.execute("SELECT vip_license_keys_json FROM admin_config WHERE id = 1").fetchone()
    keys_list = json.loads(cfg["vip_license_keys_json"] or "[]") if cfg else []
    found = None
    for item in keys_list:
        if item.get("key") == key_in and not item.get("redeemed_by"):
            item["redeemed_by"] = mob
            item["redeemed_at"] = datetime.utcnow().isoformat()
            found = item
            break
    if not found:
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid or already redeemed VIP License Key")
    conn.execute("UPDATE admin_config SET vip_license_keys_json = ? WHERE id = 1", (json.dumps(keys_list),))
    conn.execute("UPDATE users SET is_vip = 1, vip_key_used = ? WHERE mobile = ?", (key_in, mob))
    conn.commit()
    conn.close()
    return {"ok": True, "is_vip": True, "message": "VIP License activated!"}


# =============================================================================
# LIVE SCANNER ROUTES (WEBSITE / GITHUB / APK / OBB / EOF)
# =============================================================================
@app.post("/api/scan/website")
@app.post("/api/scan/deep")
@app.post("/api/scan/janam-kundli")
async def scan_website_endpoint(payload: WebScanPayload):
    check_not_locked_down()
    if not payload.authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    check_and_increment_quota(payload.user_mobile)
    session_hdrs = dict(payload.auth_headers or {})
    if payload.bearer_token.strip():
        tok = payload.bearer_token.strip()
        session_hdrs["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
    if payload.session_cookie.strip():
        session_hdrs["Cookie"] = payload.session_cookie.strip()
    detailed = await audit_website_detailed(payload.url.strip(), auth_headers=session_hdrs or None)
    report = evaluate_and_record(
        payload.user_name,
        payload.user_mobile,
        payload.user_email,
        "Website / GitHub X-Ray",
        payload.url.strip(),
        detailed["findings"],
        xray_modules=detailed["xray_modules"],
    )
    if report["summary"]["critical"] > 0:
        await push_telegram_alert(
            f"🚨 KavachScan RED ALERT: {payload.url.strip()} | Score {report['security_score']}/100 | Critical: {report['summary']['critical']}"
        )
    return report


@app.post("/api/scan/apk")
@app.post("/api/scan/file")
async def scan_file_endpoint(
    file: UploadFile = File(...),
    scan_mode: str = Form("APK / OBB"),
    user_name: str = Form("Kavach Auditor"),
    user_mobile: str = Form("9876543210"),
    user_email: str = Form("user@kavachscan.pro"),
    authorized: bool = Form(True),
):
    check_not_locked_down()
    if not authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    check_and_increment_quota(user_mobile)
    content = await file.read()
    fname = file.filename or "uploaded_target.apk"
    meta = extract_file_metadata(content, fname)
    if scan_mode == "EOF Inspector":
        findings = analyze_eof(content, fname)
        xray_modules = {"reverse_engineering": {"manifest_flags": ["EOF Binary Inspector"], "extracted_api_urls": [], "hardcoded_keys_found": 0}}
    else:
        detailed = analyze_archive_bundle_detailed(content, fname)
        findings = detailed["findings"]
        xray_modules = detailed["xray_modules"]

    report = evaluate_and_record(user_name, user_mobile, user_email, scan_mode, fname, findings, xray_modules=xray_modules)
    report["file_metadata"] = {
        "filename": fname,
        "size_bytes": meta["total_bytes"],
        "size_mb": meta["size_mb"],
        "sha256_hash": meta["sha256"],
        "true_eof_offset": meta["true_eof_offset"],
        "trailing_overlay_bytes": meta["trailing_overlay_bytes"],
        "overall_entropy": meta["overall_entropy"],
    }
    return report


# =============================================================================
# 6 ENTERPRISE AUDIT, TRUST, PRIORITY, COMPARE, EVIDENCE & DUAL-PDF ROUTES
# =============================================================================
@app.post("/api/scan/apk-trust")
async def scan_apk_trust_endpoint(request: Request):
    check_not_locked_down()
    ctype = (request.headers.get("content-type") or "").lower()
    if "multipart/form-data" in ctype:
        form = await request.form()
        up = form.get("file")
        if not up or not hasattr(up, "read"):
            raise HTTPException(status_code=400, detail="APK file is required in multipart upload")
        raw = await up.read()
        fname = getattr(up, "filename", "uploaded.apk") or "uploaded.apk"
        return analyze_apk_trust(file_bytes=raw, filename=fname)

    try:
        body = await request.json()
    except Exception:
        body = {}
    return analyze_apk_trust(
        file_bytes=None,
        filename=str(body.get("filename") or body.get("target_name") or "uploaded.apk"),
        xray_modules=body.get("xray_modules"),
        findings=body.get("findings"),
    )


@app.post("/api/scan/risk-signals")
async def scan_risk_signals_endpoint(payload: TargetPayload):
    check_not_locked_down()
    return await analyze_attack_surface_risk_signals(payload.target)


@app.get("/api/scan/compare")
def compare_scans_endpoint(
    target: str = Query(""),
    before_id: Optional[int] = Query(None),
    after_id: Optional[int] = Query(None),
):
    conn = get_db()
    if target.strip():
        rows = conn.execute(
            "SELECT * FROM scan_history WHERE target_name = ? ORDER BY id DESC LIMIT 20",
            (target.strip(),),
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM scan_history ORDER BY id DESC LIMIT 20").fetchall()
    targets = [r["target_name"] for r in conn.execute("SELECT DISTINCT target_name FROM scan_history ORDER BY id DESC LIMIT 30").fetchall()]
    conn.close()

    if before_id and after_id:
        conn = get_db()
        b_row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (before_id,)).fetchone()
        a_row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (after_id,)).fetchone()
        conn.close()
        if b_row and a_row:
            trend = [{"scan_id": r["id"], "score": r["security_score"], "created_at": r["created_at"]} for r in reversed(rows)]
            res = build_scan_comparison(dict(b_row), dict(a_row), trend)
            res["history_targets"] = targets
            return res

    if len(rows) >= 2:
        after_row = dict(rows[0])
        before_row = dict(rows[1])
        trend = [{"scan_id": r["id"], "score": r["security_score"], "created_at": r["created_at"]} for r in reversed(rows)]
        res = build_scan_comparison(before_row, after_row, trend)
        res["history_targets"] = targets
        return res
    if len(rows) == 1:
        only = dict(rows[0])
        trend = [{"scan_id": only["id"], "score": only["security_score"], "created_at": only["created_at"]}]
        res = build_scan_comparison(only, only, trend)
        res["history_targets"] = targets
        return res

    return {
        "ok": True,
        "target_name": target or "No Scans Recorded Yet",
        "before_score": 0,
        "after_score": 0,
        "score_delta": 0,
        "fixed_issues": [],
        "remaining_issues": [],
        "new_issues": [],
        "trend": [],
        "history_targets": targets,
    }


@app.get("/api/scan/{scan_id}/fix-priority")
def get_scan_fix_priority(scan_id: int):
    conn = get_db()
    row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Scan record not found")
    findings = json.loads(row["findings_json"])
    fixed = json.loads(row["fixed_indices_json"] or "[]")
    data = build_fix_priority_list(findings, fixed)
    return {"ok": True, "scan_id": scan_id, "target_name": row["target_name"], **data}


@app.post("/api/scan/{scan_id}/fix-priority/toggle")
def toggle_scan_fix_priority(scan_id: int, payload: dict):
    idx = int(payload.get("index", -1))
    conn = get_db()
    row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Scan record not found")
    findings = json.loads(row["findings_json"])
    fixed_set = set(json.loads(row["fixed_indices_json"] or "[]"))
    if 0 <= idx < len(findings):
        if idx in fixed_set:
            fixed_set.remove(idx)
        else:
            fixed_set.add(idx)
    fixed_list = sorted(fixed_set)
    conn.execute("UPDATE scan_history SET fixed_indices_json = ? WHERE id = ?", (json.dumps(fixed_list), scan_id))
    conn.commit()
    conn.close()
    return {"ok": True, "scan_id": scan_id, **build_fix_priority_list(findings, fixed_list)}


@app.get("/api/scan/{scan_id}/evidence")
def get_scan_evidence(scan_id: int):
    conn = get_db()
    row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Scan record not found")
    return {
        "ok": True,
        "scan_id": scan_id,
        "target_name": row["target_name"],
        "evidence_snapshots": json.loads(row["evidence_json"] or "[]"),
    }


@app.post("/api/report/pdf")
def generate_dual_pdf_endpoint(payload: dict):
    mode = str(payload.get("mode", "technical")).lower()
    target_name = str(payload.get("target_name", "Target System"))
    target_type = str(payload.get("target_type", "Website / APK"))
    security_score = int(payload.get("security_score", 100))
    auditor_name = str(payload.get("auditor_name", "KavachScan Pro Max"))
    findings = list(payload.get("findings") or [])
    pdf_bytes = generate_dual_mode_pdf(
        mode=mode,
        target_name=target_name,
        target_type=target_type,
        security_score=security_score,
        auditor_name=auditor_name,
        findings=findings,
    )
    fname = f"KavachScan_{mode.capitalize()}_Report.pdf"
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={fname}"},
    )


# =============================================================================
# TWO-WAY LIVE VOICE AI & HINGLISH COPILOT ROUTES
# =============================================================================
@app.post("/api/ai/security-advisor")
async def ai_security_advisor(payload: AiAdvisorPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-2.5-flash"
    failover = cfg.get("failover_enabled", 1) == 1
    keys = get_server_ai_keys()
    q_text = payload.question.strip() or "Bhai is scan ki poori Hinglish security briefing do aur fix code batao."
    res = await generate_copilot_reply(
        question=q_text,
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        findings=payload.findings,
        xray_modules={},
        keys=keys,
        model_name=model_name,
        failover_enabled=failover,
        pitch_mode=payload.pitch_mode,
    )
    ans = res["reply"]["answer_hinglish"]
    code = res["reply"].get("code_snippet", "")
    advice = f"{ans}\n\nFix Code:\n{code}" if code else ans
    return {
        "ok": True,
        "slot_used": res.get("slot_used", 0),
        "model": res.get("model", model_name),
        "advice": advice,
        "reply": res["reply"],
    }


@app.post("/api/ai/chat-copilot")
async def ai_chat_copilot(payload: ChatCopilotPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-2.5-flash"
    failover = cfg.get("failover_enabled", 1) == 1
    keys = get_server_ai_keys()
    return await generate_copilot_reply(
        question=payload.question,
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        findings=payload.findings,
        xray_modules=payload.xray_modules,
        keys=keys,
        model_name=model_name,
        failover_enabled=failover,
        pitch_mode=payload.pitch_mode,
    )


@app.post("/api/ai/tts")
async def ai_tts_endpoint(payload: TtsPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    failover = cfg.get("failover_enabled", 1) == 1
    keys = get_server_ai_keys()
    return await synthesize_indian_male_voice(
        text=payload.text,
        keys=keys,
        failover_enabled=failover,
        voice_name=payload.voice or "Charon",
    )


@app.post("/api/ai/voice-ask")
async def ai_voice_ask_json(payload: VoiceAskJsonPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-2.5-flash"
    failover = cfg.get("failover_enabled", 1) == 1
    keys = get_server_ai_keys()

    audio_bytes = None
    if payload.audio_base64:
        import base64 as _b64
        try:
            audio_bytes = _b64.b64decode(payload.audio_base64)
        except Exception:
            audio_bytes = None

    return await process_voice_question(
        audio_bytes=audio_bytes,
        mime_type=payload.mime_type,
        transcript_hint=payload.transcript,
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        findings=payload.findings,
        xray_modules=payload.xray_modules,
        keys=keys,
        model_name=model_name,
        failover_enabled=failover,
        pitch_mode=payload.pitch_mode,
    )


@app.post("/api/ai/voice-ask-upload")
async def ai_voice_ask_multipart(
    audio: UploadFile = File(...),
    target_name: str = Form("Active Target"),
    target_type: str = Form("Website / API"),
    security_score: int = Form(94),
    findings_json: str = Form("[]"),
    pitch_mode: bool = Form(False),
):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-2.5-flash"
    failover = cfg.get("failover_enabled", 1) == 1
    keys = get_server_ai_keys()
    raw_audio = await audio.read()
    try:
        findings = json.loads(findings_json)
    except Exception:
        findings = []
    return await process_voice_question(
        audio_bytes=raw_audio,
        mime_type=audio.content_type or "audio/wav",
        transcript_hint="",
        target_name=target_name,
        target_type=target_type,
        security_score=security_score,
        findings=findings,
        xray_modules={},
        keys=keys,
        model_name=model_name,
        failover_enabled=failover,
        pitch_mode=pitch_mode,
    )


# =============================================================================
# CLIENT PoC & CLONE-RISK DEMO + FIX PACK ZIP ROUTES
# =============================================================================
@app.post("/api/poc/client-clone-risk")
async def poc_client_clone_risk(payload: PocPayload):
    check_not_locked_down()
    if not payload.authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    return await build_client_poc_blueprint(
        target_name=payload.target_name,
        target_type=payload.target_type,
        findings=payload.findings,
        xray_modules=payload.xray_modules,
    )


@app.post("/api/poc/retest")
async def poc_retest(payload: PocRetestPayload):
    check_not_locked_down()
    return await retest_poc_routes(payload.routes)


@app.post("/api/poc/fix-pack.zip")
async def download_fix_pack_zip(payload: PocPayload):
    zip_bytes = build_fix_pack_zip(payload.target_name, payload.findings)
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": "attachment; filename=kavachscan-complete-fix-pack.zip"},
    )


# =============================================================================
# 50-TOOL PENTEST & DEFENSE LAB ROUTES
# =============================================================================
@app.get("/api/tools/catalog")
def get_tools_catalog():
    return {"ok": True, "count": len(TOOLS_CATALOG), "tools": TOOLS_CATALOG}


@app.post("/api/tools/repeater")
async def tools_repeater(payload: RepeaterPayload):
    check_not_locked_down()
    res = await run_pentest_tool("TOOL-01", target=payload.url, method=payload.method, headers=payload.headers)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("summary_hi", "Repeater failed"))
    hdrs = res.get("headers") or {}
    return {
        "ok": True,
        "status": int(str(res.get("status_badge", "200")).split()[1]) if "HTTP " in str(res.get("status_badge", "")) else 200,
        "latency_ms": 0,
        "headers": hdrs,
        "body_preview": res.get("body_preview", ""),
    }


@app.post("/api/tools/run/{tool_id}")
async def run_specific_tool(tool_id: str, payload: ToolRunPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-2.5-flash"
    keys = get_server_ai_keys()
    return await run_pentest_tool(
        tool_id=tool_id,
        target=payload.target,
        code_input=payload.code_input,
        method=payload.method,
        headers=payload.headers,
        ai_keys=keys,
        model_name=model_name,
    )


# =============================================================================
# 10 ULTRA-PRO WORLD-FIRST ROUTES (ULTRA-01 TO ULTRA-10)
# =============================================================================
@app.post("/api/ultra/auto-heal-pr")
async def ultra_auto_heal_pr(payload: AutoHealPrPayload):
    check_not_locked_down()
    return await create_github_auto_heal_pr(
        repo_url=payload.repo_url,
        github_token=payload.github_token,
        target_name=payload.target_name,
        findings=payload.findings,
        authorized=payload.authorized,
    )


@app.post("/api/ultra/storyboard")
def ultra_storyboard(payload: PocPayload):
    return build_exploit_chain_storyboard(
        target_name=payload.target_name,
        target_type=payload.target_type,
        findings=payload.findings,
        xray_modules=payload.xray_modules,
    )


@app.post("/api/ultra/pitch-mode")
async def ultra_pitch_mode(payload: ChatCopilotPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-2.5-flash"
    keys = get_server_ai_keys()
    return await generate_copilot_reply(
        question=payload.question or "Client meeting mein financial impact (INR/USD), DPDP Act & CERT-In impact aur immediate patch ROI samjhao.",
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        findings=payload.findings,
        xray_modules=payload.xray_modules,
        keys=keys,
        model_name=model_name,
        failover_enabled=True,
        pitch_mode=True,
    )


@app.post("/api/ultra/breach-radar")
async def ultra_breach_radar(payload: TargetPayload):
    check_not_locked_down()
    return await run_breach_exposure_radar(payload.target)


@app.post("/api/ultra/clone-sentinel")
async def ultra_clone_sentinel(payload: TargetPayload):
    check_not_locked_down()
    return await run_clone_sentinel(payload.target)


@app.post("/api/ultra/waf-analyze")
async def ultra_waf_analyze(payload: TargetPayload):
    check_not_locked_down()
    return await run_waf_header_analysis(payload.target)


@app.post("/api/ultra/qr-url-inspect")
async def ultra_qr_inspect(payload: TargetPayload):
    check_not_locked_down()
    return await inspect_qr_or_phishing_url(payload.target)


@app.post("/api/ultra/war-room-batch")
async def ultra_war_room_batch(payload: BatchWarRoomPayload):
    check_not_locked_down()
    return await run_batch_war_room(payload.urls)


# =============================================================================
# CONSULTANT WEBSITE TRACKER, CLIENT REVIEW PDF, PACKET STREAM & BILLING
# =============================================================================
async def _probe_tracked_site(url: str, prev_score: int | None = None, prev_titles: set[str] | None = None) -> dict:
    norm = normalize_url(url)
    detailed = await audit_website_detailed(norm)
    findings = detailed["findings"]
    score, _ = calculate_score(findings)
    srv = detailed["xray_modules"].get("server_origin") or {}
    tls = srv.get("tls") or {}
    ssl_exp = str(tls.get("not_after") or ("Active" if srv.get("ssl_active") else "Missing"))
    uptime_ok = not any(f.get("category") in ("Connection / TLS Error", "Target Validation / DNS Error") for f in findings)
    clone_info = await run_clone_sentinel(norm)
    clone_count = int(clone_info.get("active_lookalikes", 0))

    cur_titles = {str(f.get("title_en") or f.get("title_hi")) for f in findings}
    new_risks = len(cur_titles - prev_titles) if prev_titles is not None else len(cur_titles)

    if prev_score is not None and score < prev_score:
        badge = "Score Dropped"
    elif prev_titles is not None and new_risks > 0:
        badge = "New Risk Found"
    elif score < 60:
        badge = "New Risk Found"
    else:
        badge = "Healthy"

    return {
        "norm_url": norm,
        "score": score,
        "ssl_exp": ssl_exp,
        "uptime_ok": 1 if uptime_ok else 0,
        "badge": badge,
        "new_risks": new_risks,
        "clone_count": clone_count,
        "findings": findings,
    }


@app.get("/api/tracker/list")
def tracker_list():
    conn = get_db()
    rows = conn.execute("SELECT * FROM tracked_websites ORDER BY id DESC").fetchall()
    conn.close()
    items = []
    for r in rows:
        d = dict(r)
        d["uptime_ok"] = bool(d["uptime_ok"])
        d["findings"] = json.loads(d.pop("last_findings_json") or "[]")
        items.append(d)
    return {"ok": True, "tracked": items}


@app.post("/api/tracker/watch")
async def tracker_watch(payload: TrackerWatchPayload):
    check_not_locked_down()
    res = await _probe_tracked_site(payload.url)
    now = datetime.utcnow().isoformat()
    conn = get_db()
    cur = conn.execute(
        """INSERT INTO tracked_websites
           (client_name, domain_url, contact_note, last_score, previous_score, ssl_not_after,
            uptime_ok, status_badge, new_risks_count, clone_domains_count, last_findings_json, last_checked_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            payload.client_name.strip() or "Client Site",
            res["norm_url"],
            payload.contact_note.strip(),
            res["score"],
            res["score"],
            res["ssl_exp"],
            res["uptime_ok"],
            res["badge"],
            res["new_risks"],
            res["clone_count"],
            json.dumps(res["findings"], ensure_ascii=False),
            now,
            now,
        ),
    )
    tid = cur.lastrowid
    conn.commit()
    row = dict(conn.execute("SELECT * FROM tracked_websites WHERE id = ?", (tid,)).fetchone())
    conn.close()
    row["uptime_ok"] = bool(row["uptime_ok"])
    row["findings"] = json.loads(row.pop("last_findings_json") or "[]")
    return {"ok": True, "item": row}


@app.post("/api/tracker/{tracker_id}/rescan")
async def tracker_rescan(tracker_id: int):
    check_not_locked_down()
    conn = get_db()
    existing = conn.execute("SELECT * FROM tracked_websites WHERE id = ?", (tracker_id,)).fetchone()
    if not existing:
        conn.close()
        raise HTTPException(status_code=404, detail="Tracked website not found")
    ex = dict(existing)
    prev_findings = json.loads(ex.get("last_findings_json") or "[]")
    prev_titles = {str(f.get("title_en") or f.get("title_hi")) for f in prev_findings}
    res = await _probe_tracked_site(ex["domain_url"], prev_score=int(ex["last_score"]), prev_titles=prev_titles)
    now = datetime.utcnow().isoformat()
    conn.execute(
        """UPDATE tracked_websites SET
           previous_score = ?, last_score = ?, ssl_not_after = ?, uptime_ok = ?,
           status_badge = ?, new_risks_count = ?, clone_domains_count = ?,
           last_findings_json = ?, last_checked_at = ?
           WHERE id = ?""",
        (
            ex["last_score"],
            res["score"],
            res["ssl_exp"],
            res["uptime_ok"],
            res["badge"],
            res["new_risks"],
            res["clone_count"],
            json.dumps(res["findings"], ensure_ascii=False),
            now,
            tracker_id,
        ),
    )
    conn.commit()
    updated = dict(conn.execute("SELECT * FROM tracked_websites WHERE id = ?", (tracker_id,)).fetchone())
    conn.close()
    updated["uptime_ok"] = bool(updated["uptime_ok"])
    updated["findings"] = json.loads(updated.pop("last_findings_json") or "[]")
    return {"ok": True, "item": updated}


@app.delete("/api/tracker/{tracker_id}")
def tracker_delete(tracker_id: int):
    conn = get_db()
    conn.execute("DELETE FROM tracked_websites WHERE id = ?", (tracker_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.post("/api/report/client-review-pdf")
def client_review_pdf_endpoint(payload: ClientReviewPdfPayload):
    conn = get_db()
    brand = conn.execute("SELECT * FROM agency_branding WHERE id = 1").fetchone()
    conn.close()
    b = dict(brand) if brand else {}
    pdf_bytes = generate_client_review_pdf(
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        trust_score=payload.trust_score,
        banking_upi_verdict=payload.banking_upi_verdict,
        estimated_inr_risk=payload.estimated_inr_risk,
        findings=payload.findings,
        agency_name=payload.agency_name.strip() or b.get("agency_name", "KavachScan Cyber Consultancy"),
        agency_contact=payload.agency_contact.strip() or b.get("agency_contact", "security@kavachscan.pro"),
        agency_tagline=payload.agency_tagline.strip() or b.get("agency_tagline", "Authorized App & Web Security Review"),
    )
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=KavachScan_Client_Review_Sheet.pdf"},
    )


@app.post("/api/tools/packet-stream")
async def tools_packet_stream(payload: PacketStreamPayload):
    check_not_locked_down()
    return await inspect_live_packet_stream(
        url=payload.url,
        method=payload.method,
        auth_headers=payload.auth_headers,
    )


@app.get("/api/billing/wallet")
def billing_wallet(mobile: str = Query("")):
    mob = normalize_mobile(mobile)
    conn = get_db()
    user = conn.execute("SELECT full_name, mobile, is_vip, scan_credits FROM users WHERE mobile = ?", (mob,)).fetchone()
    conn.close()
    credits = int(user["scan_credits"]) if user and user["scan_credits"] is not None else 25
    is_vip = bool(user["is_vip"]) if user else False
    return {
        "ok": True,
        "mobile": mob,
        "scan_credits": credits,
        "is_vip": is_vip,
        "upi_id": os.environ.get("KAVACH_UPI_ID", "kavachscan@upi"),
        "plans": [
            {"id": "PRO_50", "name": "50 Scan Credits", "inr": 499, "credits": 50},
            {"id": "AGENCY_200", "name": "200 Agency Credits", "inr": 1499, "credits": 200},
            {"id": "VIP_UNLIMITED", "name": "VIP Unlimited + White-Label", "inr": 2999, "credits": 1000},
        ],
    }


@app.post("/api/billing/verify")
async def billing_verify(payload: BillingVerifyPayload):
    mob = normalize_mobile(payload.mobile)
    ref = payload.payment_ref.strip()
    if len(ref) < 8:
        raise HTTPException(status_code=400, detail="Valid Razorpay Payment ID (pay_...) or 12-digit UPI UTR required")

    # Optional live Razorpay Payment API check if keys configured on Render
    rzp_id = os.environ.get("RAZORPAY_KEY_ID", "").strip()
    rzp_sec = os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
    if rzp_id and rzp_sec and ref.startswith("pay_"):
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                r = await client.get(f"https://api.razorpay.com/v1/payments/{ref}", auth=(rzp_id, rzp_sec))
                if r.status_code != 200:
                    raise HTTPException(status_code=400, detail="Razorpay payment ID could not be verified")
        except HTTPException:
            raise
        except Exception:
            pass

    plan_credits = {"PRO_50": 50, "AGENCY_200": 200, "VIP_UNLIMITED": 1000}.get(payload.plan.upper(), 50)
    make_vip = payload.plan.upper() == "VIP_UNLIMITED"

    conn = get_db()
    user = conn.execute("SELECT id, scan_credits FROM users WHERE mobile = ?", (mob,)).fetchone()
    new_bal = plan_credits
    if user:
        new_bal = int(user["scan_credits"] or 0) + plan_credits
        conn.execute(
            "UPDATE users SET scan_credits = ?, is_vip = CASE WHEN ? THEN 1 ELSE is_vip END WHERE mobile = ?",
            (new_bal, 1 if make_vip else 0, mob),
        )
        conn.commit()
    conn.close()
    return {"ok": True, "scan_credits": new_bal, "is_vip": make_vip, "verified_ref": ref}


@app.get("/api/agency/branding")
def get_agency_branding():
    conn = get_db()
    row = conn.execute("SELECT * FROM agency_branding WHERE id = 1").fetchone()
    conn.close()
    return {"ok": True, "branding": dict(row) if row else {}}


@app.post("/api/agency/branding")
def update_agency_branding(payload: AgencyBrandingPayload):
    conn = get_db()
    conn.execute(
        """UPDATE agency_branding SET agency_name = ?, agency_contact = ?, agency_tagline = ?, logo_initials = ? WHERE id = 1""",
        (payload.agency_name.strip(), payload.agency_contact.strip(), payload.agency_tagline.strip(), payload.logo_initials.strip()[:4]),
    )
    conn.commit()
    row = dict(conn.execute("SELECT * FROM agency_branding WHERE id = 1").fetchone())
    conn.close()
    return {"ok": True, "branding": row}


@app.post("/api/ultra/handover/create")
def ultra_handover_create(payload: HandoverCreatePayload):
    if len(payload.pin.strip()) < 4:
        raise HTTPException(status_code=400, detail="PIN must be at least 4 characters")
    share_id = uuid.uuid4().hex[:10].upper()
    score, _ = calculate_score(payload.findings)
    conn = get_db()
    conn.execute(
        """INSERT INTO handover_trackers
           (share_id, pin_hash, target_name, target_type, findings_json, fixed_indices_json, security_score, created_at)
           VALUES (?, ?, ?, ?, ?, '[]', ?, ?)""",
        (
            share_id,
            hash_pw(payload.pin),
            payload.target_name,
            payload.target_type,
            json.dumps(payload.findings, ensure_ascii=False),
            score,
            datetime.utcnow().isoformat(),
        ),
    )
    conn.commit()
    conn.close()
    return {"ok": True, "share_id": share_id, "security_score": score}


@app.get("/api/ultra/handover/{share_id}")
def ultra_handover_get(share_id: str, pin: str = Query(...)):
    conn = get_db()
    row = conn.execute("SELECT * FROM handover_trackers WHERE share_id = ?", (share_id.upper(),)).fetchone()
    conn.close()
    if not row or row["pin_hash"] != hash_pw(pin):
        raise HTTPException(status_code=401, detail="Invalid Share ID or Handover PIN")
    findings = json.loads(row["findings_json"])
    fixed_indices = json.loads(row["fixed_indices_json"])
    remaining = [f for i, f in enumerate(findings) if i not in fixed_indices]
    live_score, summary = calculate_score(remaining)
    return {
        "ok": True,
        "share_id": row["share_id"],
        "target_name": row["target_name"],
        "target_type": row["target_type"],
        "findings": findings,
        "fixed_indices": fixed_indices,
        "live_security_score": live_score,
        "summary": summary,
        "supreme_100": live_score == 100,
    }


@app.post("/api/ultra/handover/{share_id}/toggle")
def ultra_handover_toggle(share_id: str, payload: HandoverTogglePayload):
    conn = get_db()
    row = conn.execute("SELECT * FROM handover_trackers WHERE share_id = ?", (share_id.upper(),)).fetchone()
    if not row or row["pin_hash"] != hash_pw(payload.pin):
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid Share ID or Handover PIN")
    findings = json.loads(row["findings_json"])
    fixed_indices = set(json.loads(row["fixed_indices_json"]))
    idx = payload.finding_index
    if 0 <= idx < len(findings):
        if idx in fixed_indices:
            fixed_indices.remove(idx)
        else:
            fixed_indices.add(idx)
    fixed_list = sorted(fixed_indices)
    remaining = [f for i, f in enumerate(findings) if i not in fixed_indices]
    live_score, _ = calculate_score(remaining)
    conn.execute(
        "UPDATE handover_trackers SET fixed_indices_json = ?, security_score = ? WHERE share_id = ?",
        (json.dumps(fixed_list), live_score, share_id.upper()),
    )
    conn.commit()
    conn.close()
    return {"ok": True, "fixed_indices": fixed_list, "live_security_score": live_score, "supreme_100": live_score == 100}


@app.post("/api/ultra/trust-seal")
def ultra_trust_seal(payload: CertificatePayload):
    return build_trust_seal_payload(payload.target_name, payload.security_score, payload.auditor_name)


@app.post("/api/ultra/certificate.pdf")
def ultra_certificate_pdf(payload: CertificatePayload):
    pdf_bytes = generate_audit_certificate_pdf(
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        auditor_name=payload.auditor_name,
        findings=payload.findings,
    )
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=KavachScan_Verified_Certificate.pdf"},
    )


# =============================================================================
# MASTER RED-ALERT ADMIN CONTROL ROUTES
# =============================================================================
@app.post("/api/admin/system-config")
def update_admin_config(payload: AdminConfigPayload, pin: str = Query("")):
    effective_pin = payload.pin.strip() or pin.strip()
    verify_admin_pin(effective_pin)
    conn = get_db()
    existing = conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()
    ex = dict(existing) if existing else {}
    p1 = payload.primary_ai_key.strip() or ex.get("primary_ai_key", "")
    p2 = payload.backup_ai_key_2.strip() or ex.get("backup_ai_key_2", "")
    p3 = payload.backup_ai_key_3.strip() or ex.get("backup_ai_key_3", "")
    lockdown = (1 if payload.emergency_lockdown else 0) if payload.emergency_lockdown is not None else ex.get("emergency_lockdown", 0)

    conn.execute(
        """UPDATE admin_config SET
           active_ai_model = ?, custom_ai_endpoint = ?, failover_enabled = ?,
           daily_free_scans = ?, vip_paywall_enabled = ?, telegram_chat_id = ?,
           watchdog_enabled = ?, watchdog_targets_json = ?,
           primary_ai_key = ?, backup_ai_key_2 = ?, backup_ai_key_3 = ?,
           emergency_lockdown = ?
           WHERE id = 1""",
        (
            payload.active_ai_model,
            payload.custom_ai_endpoint,
            1 if payload.failover_enabled else 0,
            payload.daily_free_scans,
            1 if payload.vip_paywall_enabled else 0,
            payload.telegram_chat_id.strip(),
            1 if payload.watchdog_enabled else 0,
            json.dumps(payload.watchdog_targets or ["https://example.com"]),
            p1,
            p2,
            p3,
            lockdown,
        ),
    )
    conn.commit()
    conn.close()
    return {"ok": True, "key_slots": get_masked_key_slots()}


@app.get("/api/admin/red-alerts")
def get_admin_red_alerts(pin: str):
    verify_admin_pin(pin)
    conn = get_db()
    alerts = conn.execute("SELECT * FROM red_alert_scans ORDER BY id DESC LIMIT 200").fetchall()
    users = conn.execute(
        "SELECT id, full_name, mobile, email, vulnerable_scans_count, daily_scans_used, is_vip, created_at FROM users ORDER BY id DESC"
    ).fetchall()
    cfg_row = conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()
    conn.close()

    parsed_alerts = []
    for a in alerts:
        item = dict(a)
        item["findings"] = json.loads(item.pop("findings_json"))
        parsed_alerts.append(item)

    cfg_clean = {}
    if cfg_row:
        c = dict(cfg_row)
        cfg_clean = {
            "active_ai_model": c.get("active_ai_model", "gemini-2.5-flash"),
            "custom_ai_endpoint": c.get("custom_ai_endpoint", ""),
            "failover_enabled": c.get("failover_enabled", 1) == 1,
            "daily_free_scans": c.get("daily_free_scans", 5),
            "vip_paywall_enabled": c.get("vip_paywall_enabled", 0) == 1,
            "telegram_chat_id": c.get("telegram_chat_id", ""),
            "watchdog_enabled": c.get("watchdog_enabled", 1) == 1,
            "watchdog_targets": json.loads(c.get("watchdog_targets_json") or '["https://example.com"]'),
            "vip_license_keys": json.loads(c.get("vip_license_keys_json") or "[]"),
            "emergency_lockdown": c.get("emergency_lockdown", 0) == 1,
        }

    user_list = []
    for u in users:
        ud = dict(u)
        ud["is_vip"] = bool(ud.get("is_vip"))
        user_list.append(ud)

    return {
        "red_alerts": parsed_alerts,
        "users": user_list,
        "admin_config": cfg_clean,
        "key_slots": get_masked_key_slots(),
    }


@app.post("/api/admin/test-ai")
async def admin_test_ai(payload: AdminPinPayload, pin: str = Query("")):
    verify_admin_pin(payload.pin.strip() or pin.strip())
    cfg = _get_cfg_row()
    model = payload.model or cfg.get("active_ai_model") or "gemini-2.5-flash"
    return await test_ai_slots(get_server_ai_keys(), model)


@app.post("/api/admin/generate-vip-key")
def admin_generate_vip_key(payload: AdminPinPayload, pin: str = Query("")):
    verify_admin_pin(payload.pin.strip() or pin.strip())
    new_key = f"KVCH-VIP-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
    conn = get_db()
    row = conn.execute("SELECT vip_license_keys_json FROM admin_config WHERE id = 1").fetchone()
    keys_list = json.loads(row["vip_license_keys_json"] or "[]") if row else []
    keys_list.insert(0, {"key": new_key, "created_at": datetime.utcnow().isoformat(), "redeemed_by": None})
    conn.execute("UPDATE admin_config SET vip_license_keys_json = ? WHERE id = 1", (json.dumps(keys_list),))
    conn.commit()
    conn.close()
    return {"ok": True, "new_key": new_key, "vip_license_keys": keys_list}


@app.post("/api/admin/test-watchdog")
async def admin_test_watchdog(payload: AdminPinPayload, pin: str = Query("")):
    verify_admin_pin(payload.pin.strip() or pin.strip())
    cfg = _get_cfg_row()
    targets = json.loads(cfg.get("watchdog_targets_json") or '["https://example.com"]')
    report = await run_batch_war_room(targets[:10])
    tg_sent = await push_telegram_alert(
        f"🛡️ KavachScan 24x7 Watchdog Report: Scanned {report.get('scanned_count', 0)} targets. Weakest: {report.get('weakest_target', 'N/A')}"
    )
    return {
        "ok": True,
        "matrix": report.get("matrix", []),
        "telegram_pushed": tg_sent,
        "summary_hi": f"Watchdog Complete ✅ ({report.get('scanned_count', 0)} targets scanned; weakest: {report.get('weakest_target', 'N/A')})",
    }


@app.post("/api/admin/lockdown")
def admin_toggle_lockdown(payload: AdminLockdownPayload, pin: str = Query("")):
    verify_admin_pin(payload.pin.strip() or pin.strip())
    conn = get_db()
    conn.execute("UPDATE admin_config SET emergency_lockdown = ? WHERE id = 1", (1 if payload.enabled else 0,))
    conn.commit()
    conn.close()
    return {"ok": True, "emergency_lockdown": payload.enabled}


@app.get("/api/admin/export-pdf/{alert_id}")
def export_alert_pdf(alert_id: int, pin: str):
    verify_admin_pin(pin)
    conn = get_db()
    row = conn.execute("SELECT * FROM red_alert_scans WHERE id = ?", (alert_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    findings = json.loads(row["findings_json"])
    pdf_bytes = generate_audit_certificate_pdf(
        target_name=row["target_name"],
        target_type=row["target_type"],
        security_score=row["security_score"],
        auditor_name=f"{row['user_name']} ({row['user_mobile']})",
        findings=findings,
    )
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=KavachScan_Report_{alert_id}.pdf"},
    )
