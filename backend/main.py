import io
import os
import json
import sqlite3
import hashlib
import httpx
from datetime import datetime
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from scanner.web_auditor import audit_website
from scanner.apk_obb_analyzer import analyze_archive_bundle
from scanner.eof_analyzer import analyze_eof

app = FastAPI(title="KavachScan Pro Security & EOF Auditor API", version="2.0.0")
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
        vip_paywall_enabled INTEGER DEFAULT 0
    );
    INSERT OR IGNORE INTO admin_config (id, active_ai_model, failover_enabled, daily_free_scans, vip_paywall_enabled)
    VALUES (1, 'gemini-2.5-flash', 1, 5, 0);
    """)
    conn.commit()
    conn.close()

init_db()

class AuthPayload(BaseModel):
    full_name: str = ""
    mobile: str
    email: str = ""
    password: str

class WebScanPayload(BaseModel):
    url: str
    user_name: str
    user_mobile: str
    user_email: str
    authorized: bool = True

class AdminConfigPayload(BaseModel):
    pin: str
    active_ai_model: str = "gemini-2.5-flash"
    custom_ai_endpoint: str = ""
    failover_enabled: bool = True
    daily_free_scans: int = 5
    vip_paywall_enabled: bool = False

class AiAdvisorPayload(BaseModel):
    target_name: str
    target_type: str
    security_score: int
    findings: list[dict]

def hash_pw(pw: str) -> str:
    return hashlib.sha256(pw.strip().encode()).hexdigest()

def normalize_mobile(m: str) -> str:
    digits = "".join(ch for ch in m if ch.isdigit())
    return digits[-10:] if len(digits) >= 10 else digits

def get_server_ai_keys() -> list[tuple[int, str]]:
    keys = []
    for idx, env_var in enumerate(["GEMINI_API_KEY", "GEMINI_BACKUP_KEY_2", "GEMINI_BACKUP_KEY_3"], start=1):
        val = os.environ.get(env_var, "").strip()
        if val:
            keys.append((idx, val))
    return keys

@app.get("/api/health")
def health():
    return {"status": "online", "service": "KavachScan Pro", "timestamp": datetime.utcnow().isoformat()}

@app.post("/api/auth/register")
def register(payload: AuthPayload):
    mob = normalize_mobile(payload.mobile)
    if len(mob) < 10:
        raise HTTPException(status_code=400, detail="Valid 10-digit mobile number required")
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (full_name, mobile, email, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            (payload.full_name.strip(), mob, payload.email.strip(), hash_pw(payload.password), datetime.utcnow().isoformat())
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="Mobile number already registered")
    conn.close()
    return {"ok": True, "user": {"full_name": payload.full_name.strip(), "mobile": mob, "email": payload.email.strip()}}

@app.post("/api/auth/login")
def login(payload: AuthPayload):
    mob = normalize_mobile(payload.mobile)
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE mobile = ?", (mob,)).fetchone()
    conn.close()
    if not row or row["password_hash"] != hash_pw(payload.password):
        raise HTTPException(status_code=401, detail="Invalid mobile number or password")
    return {"ok": True, "user": {"full_name": row["full_name"], "mobile": row["mobile"], "email": row["email"]}}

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
        raise HTTPException(status_code=429, detail=f"Daily free scan quota ({cfg['daily_free_scans']}) reached. Upgrade to VIP.")
    conn.execute("UPDATE users SET daily_scans_used = ?, last_scan_date = ? WHERE mobile = ?", (used + 1, today, mob))
    conn.commit()
    conn.close()

def evaluate_and_record(user_name: str, user_mobile: str, user_email: str, target_type: str, target_name: str, findings: list[dict]) -> dict:
    crit = sum(1 for f in findings if f["severity"] == "Critical")
    high = sum(1 for f in findings if f["severity"] == "High")
    med = sum(1 for f in findings if f["severity"] == "Medium")
    low = sum(1 for f in findings if f["severity"] == "Low")
    total_bugs = crit + high + med + low

    penalty = crit * 30 + high * 20 + med * 10 + low * 5
    score = max(0, 100 - penalty)

    pushed_to_admin = False
    if total_bugs > 0:
        pushed_to_admin = True
        conn = get_db()
        conn.execute(
            """INSERT INTO red_alert_scans
               (user_name, user_mobile, user_email, target_type, target_name, security_score,
                critical_count, high_count, medium_count, low_count, findings_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (user_name, normalize_mobile(user_mobile), user_email, target_type, target_name,
             score, crit, high, med, low, json.dumps(findings, ensure_ascii=False), datetime.utcnow().isoformat())
        )
        conn.execute(
            "UPDATE users SET vulnerable_scans_count = vulnerable_scans_count + 1 WHERE mobile = ?",
            (normalize_mobile(user_mobile),)
        )
        conn.commit()
        conn.close()

    return {
        "target_type": target_type,
        "target_name": target_name,
        "security_score": score,
        "is_100_percent_safe": total_bugs == 0,
        "red_alert_triggered": pushed_to_admin,
        "summary": {"critical": crit, "high": high, "medium": med, "low": low, "total": total_bugs},
        "findings": findings
    }

@app.post("/api/scan/website")
@app.post("/api/scan/deep")
@app.post("/api/scan/janam-kundli")
async def scan_website_endpoint(payload: WebScanPayload):
    if not payload.authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    check_and_increment_quota(payload.user_mobile)
    findings = await audit_website(payload.url.strip())
    return evaluate_and_record(payload.user_name, payload.user_mobile, payload.user_email, "Website / GitHub X-Ray", payload.url.strip(), findings)

@app.post("/api/scan/apk")
@app.post("/api/scan/file")
async def scan_file_endpoint(
    file: UploadFile = File(...),
    scan_mode: str = Form("APK / OBB"),
    user_name: str = Form(...),
    user_mobile: str = Form(...),
    user_email: str = Form(...),
    authorized: bool = Form(True)
):
    if not authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    check_and_increment_quota(user_mobile)
    content = await file.read()
    fname = file.filename or "uploaded_target.apk"
    file_sha256 = hashlib.sha256(content).hexdigest()
    file_size_mb = round(len(content) / (1024 * 1024), 2)
    if scan_mode == "EOF Inspector":
        findings = analyze_eof(content, fname)
    else:
        findings = analyze_archive_bundle(content, fname)
    report = evaluate_and_record(user_name, user_mobile, user_email, scan_mode, fname, findings)
    report["file_metadata"] = {
        "filename": fname,
        "size_bytes": len(content),
        "size_mb": file_size_mb,
        "sha256_hash": file_sha256,
    }
    return report

@app.post("/api/ai/security-advisor")
async def ai_security_advisor(payload: AiAdvisorPayload):
    conn = get_db()
    cfg = conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()
    conn.close()
    model_name = cfg["active_ai_model"] if cfg else "gemini-2.5-flash"
    keys = get_server_ai_keys()
    if not keys:
        raise HTTPException(status_code=400, detail="Server AI keys not configured in environment variables.")

    prompt = (
        "Tu ek grounded, practical Hinglish cybersecurity expert dost hai. "
        f"Target: {payload.target_name} ({payload.target_type}), Score: {payload.security_score}/100. "
        f"Findings: {json.dumps(payload.findings, ensure_ascii=False)}. "
        "Explain clearly in Hinglish: (1) Kya code GitHub par PUBLIC hai aur kaunsi .env/config files khuli hain, "
        "(2) Server kahan se chal raha hai (Cloud provider, IP, SSL, Tech Stack), "
        "(3) Kya open Admin Panels (/admin), APIs, ya database (/.json) se sab data mil raha hai, "
        "(4) Secondary Admin Panel Reality check, (5) Exact Password/Token Leak Location, and (6) Step-by-step Fix Code."
    )

    async with httpx.AsyncClient(timeout=20.0) as client:
        for slot, api_key in keys:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={api_key}"
            try:
                resp = await client.post(url, json={"contents": [{"parts": [{"text": prompt}]}]})
                if resp.status_code == 200:
                    data = resp.json()
                    text = data["candidates"][0]["content"]["parts"][0]["text"]
                    return {"ok": True, "slot_used": slot, "model": model_name, "advice": text}
            except Exception:
                continue
    raise HTTPException(status_code=500, detail="All AI failover slots exhausted or unreachable.")

@app.post("/api/admin/system-config")
def update_admin_config(payload: AdminConfigPayload):
    verify_admin_pin(payload.pin)
    conn = get_db()
    conn.execute(
        """UPDATE admin_config SET active_ai_model = ?, custom_ai_endpoint = ?,
           failover_enabled = ?, daily_free_scans = ?, vip_paywall_enabled = ? WHERE id = 1""",
        (payload.active_ai_model, payload.custom_ai_endpoint, 1 if payload.failover_enabled else 0,
         payload.daily_free_scans, 1 if payload.vip_paywall_enabled else 0)
    )
    conn.commit()
    conn.close()
    return {"ok": True}

@app.get("/api/admin/red-alerts")
def get_admin_red_alerts(pin: str):
    verify_admin_pin(pin)
    conn = get_db()
    alerts = conn.execute("SELECT * FROM red_alert_scans ORDER BY id DESC LIMIT 200").fetchall()
    users = conn.execute("SELECT id, full_name, mobile, email, vulnerable_scans_count, daily_scans_used, is_vip, created_at FROM users ORDER BY id DESC").fetchall()
    cfg = conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()
    conn.close()
    parsed_alerts = []
    for a in alerts:
        item = dict(a)
        item["findings"] = json.loads(item.pop("findings_json"))
        parsed_alerts.append(item)
    return {"red_alerts": parsed_alerts, "users": [dict(u) for u in users], "admin_config": dict(cfg) if cfg else {}}

@app.get("/api/admin/export-pdf/{alert_id}")
def export_alert_pdf(alert_id: int, pin: str):
    verify_admin_pin(pin)
    conn = get_db()
    row = conn.execute("SELECT * FROM red_alert_scans WHERE id = ?", (alert_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    y = 800
    c.setFont("Helvetica-Bold", 16)
    c.drawString(40, y, f"KavachScan Pro — RED ALERT Security Audit #{row['id']}")
    y -= 25
    c.setFont("Helvetica", 11)
    c.drawString(40, y, f"Target ({row['target_type']}): {row['target_name']} | Score: {row['security_score']}/100")
    y -= 18
    c.drawString(40, y, f"Checked By: {row['user_name']} | Mobile: {row['user_mobile']} | Email: {row['user_email']}")
    y -= 30

    for idx, f in enumerate(json.loads(row["findings_json"]), start=1):
        if y < 100:
            c.showPage()
            y = 800
        c.setFont("Helvetica-Bold", 11)
        c.drawString(40, y, f"{idx}. [{f['severity']}] {f['title_en']}")
        y -= 15
        c.setFont("Helvetica", 10)
        c.drawString(55, y, f"Location: {f['exact_location']}")
        y -= 14
        c.drawString(55, y, f"Risk: {f['attack_risk_en'][:95]}")
        y -= 22

    c.save()
    buf.seek(0)
    return StreamingResponse(buf, media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=KavachScan_Report_{alert_id}.pdf"})
