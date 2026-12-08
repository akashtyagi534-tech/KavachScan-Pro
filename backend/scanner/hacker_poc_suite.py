"""KavachScan Pro Max v4.0.0 — 6 Live Hacker-View Read-Only PoC & Recon Tools.

All probes are strictly read-only, non-destructive, 8s-timeout bounded, and
enforced through is_public_target SSRF guards.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import io
import ipaddress
import json
import re
import socket
import time
import zipfile
from urllib.parse import urljoin, urlparse

import httpx

from scanner.secrets_engine import (
    is_ignored_framework_url,
    mask_secret,
    scan_text_for_secrets,
)
from scanner.web_auditor import is_public_target, normalize_url

_WEAK_JWT_SECRETS = (
    "secret",
    "password",
    "123456",
    "12345678",
    "qwerty",
    "admin",
    "changeme",
    "your-256-bit-secret",
    "my_secret_key",
    "jwt_secret",
    "supersecret",
    "secretkey",
    "test",
    "dev",
    "development",
    "default",
    "12345",
    "letmein",
    "kavach",
    "token_secret",
)

_SENSITIVE_POC_PATHS = (
    ("/.env", "Critical", "Environment Variables & Secrets File"),
    ("/.git/HEAD", "Critical", "Git HEAD Reference Metadata"),
    ("/wp-config.php.bak", "Critical", "WordPress DB Config Backup"),
    ("/backup.zip", "Critical", "Compressed Site Backup Archive"),
    ("/phpinfo.php", "High", "PHP Runtime Configuration Page"),
    ("/server-status", "Medium", "Apache Mod_Status Diagnostics"),
    ("/actuator/env", "Critical", "Spring Boot Actuator Env"),
    ("/api/swagger.json", "Medium", "OpenAPI / Swagger Specification"),
    ("/.well-known/security.txt", "Info", "RFC 9116 Security Contact File"),
)

_CLOUDFLARE_CIDRS = (
    ipaddress.ip_network("104.16.0.0/13"),
    ipaddress.ip_network("104.24.0.0/14"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"),
    ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"),
    ipaddress.ip_network("141.101.64.0/18"),
    ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("197.234.240.0/22"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("131.0.72.0/22"),
)


def _is_cloudflare_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.version != 4:
            return False
        return any(addr in net for net in _CLOUDFLARE_CIDRS)
    except Exception:
        return False


def _extract_root_domain(host: str) -> str:
    clean = (host or "").lower().strip().rstrip(".")
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    second_level = {"co", "com", "org", "net", "gov", "ac", "edu"}
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in second_level:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _redact_preview_text(raw: str, limit: int = 120) -> str:
    cleaned = re.sub(r"[\r\n\t]+", " ", (raw or "").strip())
    # Mask values after = or : for sensitive keys while preserving key context
    cleaned = re.sub(
        r"(?i)([a-z0-9_]*(?:key|secret|token|pass|pwd|dsn|url|auth)[a-z0-9_]*\s*[:=]\s*)([^\s,;]{4,})",
        r"\1****",
        cleaned,
    )
    return cleaned[:limit]


async def _resolve_public_ipv4(hostname: str) -> str | None:
    def _lookup() -> str | None:
        try:
            infos = socket.getaddrinfo(hostname, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
            for item in infos:
                ip = item[4][0]
                addr = ipaddress.ip_address(ip)
                if not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast):
                    return ip
        except Exception:
            return None
        return None

    return await asyncio.to_thread(_lookup)


# ---------------------------------------------------------------------------
# 1. ORIGIN IP MAPPER (CRT.SH + SUBDOMAIN CDN BYPASS EXPOSURE AUDIT)
# ---------------------------------------------------------------------------
async def run_origin_ip_mapper(target_url: str) -> dict:
    norm = normalize_url(target_url)
    allowed, resolved_ip, reason = is_public_target(norm)
    if not allowed:
        raise ValueError(reason or "Blocked private or invalid host")

    parsed = urlparse(norm)
    host = (parsed.hostname or "").lower()
    root_domain = _extract_root_domain(host)

    cdn_detected = "None Detected"
    root_headers: dict[str, str] = {}
    ct_subdomains: list[str] = []

    async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, verify=False) as client:
        async def _probe_root():
            try:
                r = await client.get(norm, headers={"User-Agent": "KavachScan-PoC-Mapper/4.0"})
                return {k.lower(): v for k, v in r.headers.items()}
            except Exception:
                return {}

        async def _query_crt_sh():
            try:
                cr = await client.get(
                    f"https://crt.sh/?q=%25.{root_domain}&output=json",
                    headers={"User-Agent": "KavachScan-PoC-Mapper/4.0"},
                )
                if cr.status_code == 200 and cr.text.strip().startswith("["):
                    rows = cr.json()[:80]
                    names: set[str] = set()
                    for row in rows:
                        nv = str(row.get("name_value") or "")
                        for line in nv.splitlines():
                            cand = line.strip().lower().lstrip("*.")
                            if cand and cand.endswith(root_domain) and cand != host and " " not in cand:
                                names.add(cand)
                    return sorted(names)[:8]
            except Exception:
                return []
            return []

        root_headers, ct_subdomains = await asyncio.gather(_probe_root(), _query_crt_sh())

    srv = root_headers.get("server", "").lower()
    if "cf-ray" in root_headers or "cloudflare" in srv or _is_cloudflare_ip(resolved_ip or ""):
        cdn_detected = "Cloudflare"
    elif "cloudfront" in str(root_headers.get("via", "")).lower() or "x-amz-cf-id" in root_headers:
        cdn_detected = "AWS CloudFront"
    elif "x-served-by" in root_headers and "cache-" in root_headers.get("x-served-by", "").lower():
        cdn_detected = "Fastly CDN"
    elif "x-vercel-id" in root_headers:
        cdn_detected = "Vercel Edge"
    elif "akamai" in srv or "x-akamai-transformed" in root_headers:
        cdn_detected = "Akamai CDN"

    common_prefixes = ("direct", "origin", "mail", "cpanel", "dev", "staging", "api", "old")
    candidates: list[str] = [f"{p}.{root_domain}" for p in common_prefixes]
    for s in ct_subdomains:
        if s not in candidates:
            candidates.append(s)
    candidates = candidates[:14]

    async def _check_sub(sub: str) -> dict:
        ip = await _resolve_public_ipv4(sub)
        is_cf = bool(ip and _is_cloudflare_ip(ip))
        same_as_root = bool(ip and resolved_ip and ip == resolved_ip)
        direct_leak = bool(ip and not is_cf and not same_as_root)
        return {
            "subdomain": sub,
            "resolved_ip": ip or "unresolved",
            "behind_cdn": is_cf,
            "potential_origin_leak": direct_leak,
        }

    checked = await asyncio.gather(*[_check_sub(c) for c in candidates])
    resolved_list = [c for c in checked if c["resolved_ip"] != "unresolved"]
    exposed_origins = [c for c in resolved_list if c["potential_origin_leak"]]
    is_cdn_bypass_risk = cdn_detected != "None Detected" and len(exposed_origins) > 0

    fix_patch = (
        "# 1. Restrict Origin Port 80/443 strictly to Cloudflare IPs (UFW/iptables)\n"
        "# ufw allow from 173.245.48.0/20 to any port 443\n"
        "# ufw deny 80/tcp && ufw deny 443/tcp  (after allowlisting all CDN CIDR ranges)\n"
        "# 2. Enable Cloudflare Authenticated Origin Pulls (mTLS) in Nginx:\n"
        "ssl_client_certificate /etc/nginx/certs/cloudflare-origin-pull.pem;\n"
        "ssl_verify_client on;\n"
        "# 3. Proxy mail/staging/api subdomains or move to isolated VPN host IPs."
    )

    if is_cdn_bypass_risk:
        top_exp = exposed_origins[0]
        entry_pt = f"{top_exp['subdomain']} -> Direct Public IP {top_exp['resolved_ip']} (while {host} sits behind {cdn_detected})"
        sev = "High"
        summary = f"{cdn_detected} protects {host} ({resolved_ip}), but {len(exposed_origins)} subdomain(s) resolve to direct non-CDN IP(s)."
        how_sec = (
            f"Root domain {host} par {cdn_detected} WAF laga hai, lekin {top_exp['subdomain']} seedhe server IP {top_exp['resolved_ip']} par khula hai. "
            "Server firewall par sirf CDN IPs allow karein aur Authenticated Origin Pulls ON karein."
        )
    elif exposed_origins:
        top_exp = exposed_origins[0]
        entry_pt = f"{top_exp['subdomain']} -> {top_exp['resolved_ip']} (No CDN/WAF Proxy on root {host})"
        sev = "Medium"
        summary = f"Resolved {len(resolved_list)} active subdomain(s); root {host} resolves directly to {resolved_ip} without CDN proxy."
        how_sec = (
            "Root domain aur internal/staging subdomains par Cloudflare/CDN proxy ON karein aur direct origin server ports lock karein."
        )
    else:
        entry_pt = f"{host} ({resolved_ip}) — No leaked direct origin subdomain detected"
        sev = "Safe"
        summary = f"Checked {len(candidates)} subdomains + crt.sh CT logs; no unproxied direct origin IP bypass detected."
        how_sec = "Badhiya! Koi alag direct origin IP subdomain leak nahi mila; origin firewall strict rakhein."

    pdf_finding = {
        "severity": "Low" if sev == "Safe" else sev,
        "category": "Origin IP & CDN Bypass Audit",
        "title_en": f"Origin IP & Subdomain CDN Mapping ({host})",
        "title_hi": f"{host} Origin IP aur Subdomain Exposure Check",
        "exact_location": entry_pt,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "Attacker crt.sh CT logs aur direct/staging/mail subdomains se CDN/WAF ke peeche chhupa real Origin IP nikal kar seedhe backend port hit karne ki koshish karta hai.",
        "safe_poc_command": f"curl -s 'https://crt.sh/?q=%25.{root_domain}&output=json' | head -c 300",
        "live_proof_preview": summary[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "origin_ip_mapper",
        "title": "Origin IP & CDN Bypass Mapper",
        "severity": sev,
        "target_host": host,
        "root_domain": root_domain,
        "root_ip": resolved_ip,
        "cdn_detected": cdn_detected,
        "ct_subdomains": ct_subdomains,
        "subdomains_checked": checked,
        "exposed_origins": exposed_origins,
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 2. JWT AUDITOR (SAFE DECODE + ALG/EXP/WEAK-SECRET AUDIT)
# ---------------------------------------------------------------------------
def _b64url_decode(segment: str) -> bytes:
    rem = len(segment) % 4
    padded = segment + ("=" * (4 - rem) if rem else "")
    return base64.urlsafe_b64decode(padded.encode("utf-8"))


def run_jwt_auditor(token: str) -> dict:
    raw = (token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()

    parts = raw.split(".")
    if len(parts) < 2:
        raise ValueError("Invalid JWT format. Expected eyJheader.payload.signature")

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8", errors="replace"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8", errors="replace"))
    except Exception as exc:
        raise ValueError(f"Could not Base64Url-decode JWT: {str(exc)[:80]}")

    alg = str(header.get("alg") or "unknown")
    sig_present = len(parts) == 3 and bool(parts[2].strip())
    issues: list[str] = []
    matched_weak_secret: str | None = None
    severity = "Safe"

    if alg.lower() == "none" or not sig_present:
        issues.append("CRITICAL: Token uses alg='none' or empty signature — anyone can alter claims if server fails to reject unsigned tokens.")
        severity = "Critical"

    if alg.upper() == "HS256" and len(parts) == 3 and parts[2]:
        signing_input = f"{parts[0]}.{parts[1]}".encode("utf-8")
        try:
            sig_bytes = _b64url_decode(parts[2])
            for candidate in _WEAK_JWT_SECRETS:
                calc = hmac.new(candidate.encode("utf-8"), signing_input, hashlib.sha256).digest()
                if hmac.compare_digest(calc, sig_bytes):
                    matched_weak_secret = candidate
                    issues.append(f"CRITICAL: HS256 signature verified using common weak/default dev secret ('{candidate}').")
                    severity = "Critical"
                    break
        except Exception:
            pass

    now_ts = int(time.time())
    exp_val = payload.get("exp")
    if exp_val is None:
        issues.append("MEDIUM: Missing 'exp' expiration claim — leaked tokens remain valid indefinitely.")
        if severity == "Safe":
            severity = "Medium"
    elif isinstance(exp_val, (int, float)) and exp_val < now_ts:
        issues.append("INFO: Token 'exp' timestamp is already expired (verify backend enforces exp).")
        if severity == "Safe":
            severity = "Low"

    priv_keys = [k for k in ("role", "roles", "is_admin", "admin", "scope", "permissions") if k in payload]
    if priv_keys and severity in ("Safe", "Low"):
        issues.append(f"INFO: Authorization claims present ({', '.join(priv_keys)}) — verify server validates signature & DB RBAC.")

    observed_role = payload.get("role") or payload.get("is_admin") or payload.get("scope") or "user"
    conceptual_preview = {
        "observed_alg": alg,
        "observed_role_claim": observed_role,
        "signature_status": (
            f"Weak Dev Secret ('{matched_weak_secret}')"
            if matched_weak_secret
            else ("Unsigned / alg=none" if (alg.lower() == "none" or not sig_present) else "Signed (Not cracked by weak list)")
        ),
        "risk_explanation_hi": (
            "Agar backend strict `algorithms=['HS256']` aur 256-bit random secret enforce nahi karta, toh role/admin claim trust karne se privilege escalation khatra ban jata hai."
        ),
    }

    entry_pt = f"JWT Token Header (alg={alg}, exp={'present' if exp_val is not None else 'MISSING'})"
    how_sec = (
        f"Token audit mein {len(issues)} issue(s) mile ({alg}). "
        "Hamesha backend par `algorithms=['HS256']` ya `'RS256'` whitelist karein, `alg: 'none'` block karein, `exp` mandatory rakhein, aur min 32+ random bytes env secret use karein."
    ) if issues else (
        f"Token structure clean hai (alg={alg}, exp present, weak wordlist match nahi mila). Production mein 256-bit secret rotation maintain rakhein."
    )

    fix_patch = (
        "# Python (PyJWT) Hardened Validation\n"
        "import os, jwt\n"
        "JWT_SECRET = os.environ['JWT_SIGNING_SECRET']  # 32+ random bytes\n"
        "decoded = jwt.decode(token, JWT_SECRET, algorithms=['HS256'], options={'require': ['exp', 'sub']})\n\n"
        "// Node.js (jsonwebtoken) Hardened Validation\n"
        "jwt.verify(token, process.env.JWT_SIGNING_SECRET, { algorithms: ['HS256'], clockTolerance: 5 });"
    )

    summary = "; ".join(issues) if issues else f"JWT header alg={alg}, exp present, no weak default secret match."
    pdf_finding = {
        "severity": "Info" if severity == "Safe" else severity,
        "category": "JWT Security Auditor",
        "title_en": f"JWT Claim & Secret Strength Audit (alg={alg})",
        "title_hi": f"JWT Token Security Audit (alg={alg})",
        "exact_location": entry_pt,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "Agar app alg='none', empty signature ya common weak dev secret accept kare toh role/user_id claims par authentication bypass threat hota hai.",
        "safe_poc_command": "echo '<JWT_HEADER_B64>' | base64 -d",
        "live_proof_preview": summary[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "jwt_auditor",
        "title": "JWT Security & Claim Auditor",
        "severity": severity,
        "header": header,
        "payload": payload,
        "algorithm": alg,
        "weak_secret_matched": bool(matched_weak_secret),
        "weak_secret_label": matched_weak_secret,
        "issues": issues,
        "conceptual_preview": conceptual_preview,
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 3. CLICKJACKING HEADER CHECKER + SAFE VISUAL DEMO
# ---------------------------------------------------------------------------
async def run_clickjack_check(target_url: str) -> dict:
    norm = normalize_url(target_url)
    allowed, resolved_ip, reason = is_public_target(norm)
    if not allowed:
        raise ValueError(reason or "Blocked private or invalid host")

    cur = norm
    resp = None
    async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, verify=False) as client:
        for _ in range(3):
            r = await client.get(cur, headers={"User-Agent": "KavachScan-Clickjack-Check/4.0"})
            resp = r
            if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
                nxt = urljoin(cur, r.headers["location"])
                ok_n, _, _ = is_public_target(nxt)
                if not ok_n:
                    raise ValueError("Redirect host blocked by SSRF guard")
                cur = nxt
                continue
            break

    hl = {k.lower(): v for k, v in (resp.headers.items() if resp else [])}
    xfo = hl.get("x-frame-options", "").strip()
    csp = hl.get("content-security-policy", "").strip()
    fa_match = re.search(r"frame-ancestors\s+([^;]+)", csp, re.I)
    frame_ancestors = fa_match.group(1).strip() if fa_match else ""

    xfo_ok = xfo.upper() in ("DENY", "SAMEORIGIN")
    csp_ok = bool(frame_ancestors) and "*" not in frame_ancestors and ("'none'" in frame_ancestors.lower() or "'self'" in frame_ancestors.lower())
    clickjackable = not (xfo_ok or csp_ok)

    sev = "Medium" if clickjackable else "Safe"
    entry_pt = f"{cur} [Headers: X-Frame-Options={xfo or '(MISSING)'}, CSP frame-ancestors={frame_ancestors or '(MISSING)'}]"
    how_sec = (
        f"{cur} par X-Frame-Options aur CSP frame-ancestors dono missing/permissive hain — matlab yeh page kisi bhi third-party iframe mein load hokar UI redress (Clickjacking) dikha sakta hai. Dono lock headers turant lagao."
        if clickjackable
        else f"Surakshit! {cur} par frame protection active hai (XFO={xfo or 'N/A'}, frame-ancestors={frame_ancestors or 'N/A'})."
    )

    fix_patch = (
        "# Nginx\n"
        "add_header X-Frame-Options \"DENY\" always;\n"
        "add_header Content-Security-Policy \"frame-ancestors 'none';\" always;\n\n"
        "# Apache (.htaccess)\n"
        "Header always set X-Frame-Options \"DENY\"\n"
        "Header always append Content-Security-Policy \"frame-ancestors 'none';\"\n\n"
        "# FastAPI / Express Middleware\n"
        "res.setHeader('X-Frame-Options', 'DENY');\n"
        "res.setHeader('Content-Security-Policy', \"frame-ancestors 'none'\");"
    )

    summary = (
        "VULNERABLE: Page permits third-party iframe embedding (missing X-Frame-Options & CSP frame-ancestors)."
        if clickjackable
        else "PROTECTED: Frame embedding blocked via X-Frame-Options / CSP frame-ancestors."
    )

    pdf_finding = {
        "severity": "Info" if not clickjackable else "Medium",
        "category": "Clickjacking Frame Protection",
        "title_en": f"Clickjacking Iframe Embedding Check ({urlparse(cur).netloc})",
        "title_hi": f"Clickjacking Header Protection Audit ({urlparse(cur).netloc})",
        "exact_location": entry_pt,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "X-Frame-Options aur frame-ancestors na hone par attacker ek decoy screen ke neeche aapki site ka sensitive action button invisible iframe mein rakhkar accidental clicks kara sakta hai.",
        "safe_poc_command": f"curl -sI --max-time 10 '{cur}' | grep -iE 'x-frame-options|content-security-policy'",
        "live_proof_preview": f"XFO={xfo or 'MISSING'} | frame-ancestors={frame_ancestors or 'MISSING'}",
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "clickjack_check",
        "title": "Clickjacking Frame Simulator",
        "severity": sev,
        "target_url": cur,
        "resolved_ip": resolved_ip,
        "clickjackable": clickjackable,
        "x_frame_options": xfo or "(MISSING)",
        "csp_frame_ancestors": frame_ancestors or "(MISSING)",
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 4. CONCURRENT SENSITIVE PATH EXPOSURE CHECKER
# ---------------------------------------------------------------------------
def _looks_like_exposed_path(path: str, status: int, body: str, ctype: str) -> bool:
    if status != 200:
        return False
    low = (body or "").lower()
    if "<html" in low and ("<!doctype" in low or "<title>" in low):
        if path == "/server-status" and "apache server status" in low:
            return True
        if path == "/phpinfo.php" and "php version" in low:
            return True
        return False
    if path == "/.env":
        return "=" in body
    if path == "/.git/HEAD":
        return "ref:" in low
    if path == "/wp-config.php.bak":
        return "db_name" in low or "<?php" in low
    if path == "/backup.zip":
        return body.startswith("PK") or "zip" in ctype.lower()
    if path == "/actuator/env":
        return "propertysources" in low or '"activeprofiles"' in low
    if path == "/api/swagger.json":
        return '"openapi"' in low or '"swagger"' in low or '"paths"' in low
    if path == "/.well-known/security.txt":
        return "contact:" in low
    return len(body.strip()) > 0


async def run_sensitive_paths_check(target_url: str) -> dict:
    norm = normalize_url(target_url)
    allowed, resolved_ip, reason = is_public_target(norm)
    if not allowed:
        raise ValueError(reason or "Blocked private or invalid host")

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, verify=False) as client:
        async def _probe(path: str, base_sev: str, desc: str) -> dict:
            full_u = urljoin(norm, path)
            try:
                r = await client.get(full_u, headers={"User-Agent": "KavachScan-SensitivePath-Check/4.0"})
                txt = (r.text or "")[:1200]
                ctype = r.headers.get("content-type", "")
                exposed = _looks_like_exposed_path(path, r.status_code, txt, ctype)
                is_security_txt = path == "/.well-known/security.txt"
                preview = _redact_preview_text(txt, 120) if exposed else f"HTTP {r.status_code}"
                status_badge = (
                    ("PRESENT (RFC 9116)" if exposed else "MISSING (404)")
                    if is_security_txt
                    else ("EXPOSED!" if exposed else f"BLOCKED ({r.status_code})")
                )
                return {
                    "path": path,
                    "url": full_u,
                    "description": desc,
                    "status_code": r.status_code,
                    "exposed": False if is_security_txt else exposed,
                    "status_badge": status_badge,
                    "severity": ("Info" if is_security_txt else (base_sev if exposed else "Safe")),
                    "preview": preview,
                }
            except Exception as exc:
                return {
                    "path": path,
                    "url": full_u,
                    "description": desc,
                    "status_code": 0,
                    "exposed": False,
                    "status_badge": "TIMEOUT / BLOCKED",
                    "severity": "Safe",
                    "preview": str(exc)[:80],
                }

        results = list(await asyncio.gather(*[_probe(p, s, d) for p, s, d in _SENSITIVE_POC_PATHS]))

    exposed_items = [x for x in results if x["exposed"]]
    sev = exposed_items[0]["severity"] if exposed_items else "Safe"

    fix_patch = (
        "# Nginx: Block dotfiles, VCS, backups & framework actuator paths\n"
        "location ~* (^/\\.|wp-config\\.php\\.bak|backup\\.zip|phpinfo\\.php|server-status|actuator) {\n"
        "    deny all;\n"
        "    return 404;\n"
        "}\n\n"
        "# Apache (.htaccess)\n"
        "<FilesMatch \"^(\\.(env|git|htaccess)|wp-config\\.php\\.bak|phpinfo\\.php|backup\\.zip)\">\n"
        "    Require all denied\n"
        "</FilesMatch>"
    )

    if exposed_items:
        joined_paths = ", ".join(x["path"] for x in exposed_items[:4])
        entry_pt = f"{exposed_items[0]['url']} ({joined_paths})"
        summary = f"CRITICAL EXPOSURE: {len(exposed_items)} sensitive path(s) accessible publicly: {joined_paths}"
        how_sec = f"Alert! {joined_paths} browser/API par directly khul raha hai. Nginx/Apache par `deny all; return 404;` lagao aur leaked files server webroot se delete karo."
    else:
        entry_pt = f"{norm} [All 9 sensitive routes checked — 0 exposed]"
        summary = "All sensitive config, backup, git, actuator, and phpinfo paths blocked cleanly."
        how_sec = "Badhiya! Koi `.env`, `.git/HEAD`, `backup.zip` ya `/actuator/env` public webroot par khula nahi mila."

    pdf_finding = {
        "severity": "Info" if not exposed_items else sev,
        "category": "Sensitive Path Exposure Check",
        "title_en": f"Sensitive Dotfile & Backup Probing ({urlparse(norm).netloc})",
        "title_hi": f"Sensitive Paths & Dotfile Audit ({urlparse(norm).netloc})",
        "exact_location": entry_pt,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "Automated scanners pehle second mein `.env`, `.git/HEAD` aur `/backup.zip` check karke database passwords aur full source code download kar lete hain.",
        "safe_poc_command": f"curl -sI --max-time 8 '{urljoin(norm, exposed_items[0]['path'] if exposed_items else '/.env')}'",
        "live_proof_preview": summary[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "sensitive_paths",
        "title": "Sensitive Path Exposure Radar",
        "severity": sev,
        "target_url": norm,
        "resolved_ip": resolved_ip,
        "exposed_count": len(exposed_items),
        "paths": results,
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 5. EMAIL SPOOF CHECKER (DNS-OVER-HTTPS SPF & DMARC AUDIT)
# ---------------------------------------------------------------------------
async def run_email_spoof_check(domain_or_url: str) -> dict:
    raw = (domain_or_url or "").strip()
    if not raw:
        raise ValueError("Domain or website URL is required")

    norm = normalize_url(raw)
    allowed, resolved_ip, reason = is_public_target(norm)
    if not allowed:
        raise ValueError(reason or "Blocked private or invalid domain")

    host = (urlparse(norm).hostname or "").lower()
    domain = _extract_root_domain(host)

    async def _doh_txt(qname: str) -> list[str]:
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                r = await client.get(
                    "https://cloudflare-dns.com/dns-query",
                    params={"name": qname, "type": "TXT"},
                    headers={"Accept": "application/dns-json", "User-Agent": "KavachScan-DoH/4.0"},
                )
                if r.status_code == 200:
                    data = r.json()
                    ans = data.get("Answer") or []
                    return [str(a.get("data") or "").strip().strip('"').replace('" "', "") for a in ans]
        except Exception:
            return []
        return []

    root_txts, dmarc_txts = await asyncio.gather(_doh_txt(domain), _doh_txt(f"_dmarc.{domain}"))
    spf_records = [t for t in root_txts if t.lower().startswith("v=spf1")]
    dmarc_records = [t for t in dmarc_txts if t.lower().startswith("v=dmarc1")]

    spf_val = spf_records[0] if spf_records else ""
    dmarc_val = dmarc_records[0] if dmarc_records else ""

    spf_weak = (not spf_val) or ("+all" in spf_val.lower()) or ("?all" in spf_val.lower())
    dmarc_policy_m = re.search(r"(?i)\bp=([a-z]+)", dmarc_val)
    dmarc_policy = dmarc_policy_m.group(1).lower() if dmarc_policy_m else "missing"
    dmarc_weak = dmarc_policy in ("missing", "none")

    spoofable = spf_weak or dmarc_weak
    sev = "High" if (not spf_val and not dmarc_val) else ("Medium" if spoofable else "Safe")

    fix_patch = (
        f"# Add these 2 TXT records in your DNS zone for {domain}:\n"
        f"@       IN TXT \"v=spf1 include:_spf.mx.cloudflare.net -all\"\n"
        f"_dmarc  IN TXT \"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:security@{domain}\""
    )

    entry_pt = f"DNS TXT ({domain}) -> SPF={spf_val or 'MISSING'} | _dmarc={dmarc_val or 'MISSING'}"
    if spoofable:
        how_sec = (
            f"Danger! {domain} par email spoofing mumkin hai (SPF: {'present' if spf_val else 'MISSING'}, DMARC: p={dmarc_policy}). "
            "Koi bhi aapke brand domain se fake CEO/payment phishing emails bhej sakta hai. DNS mein `v=spf1 ... -all` aur `_dmarc` par `p=reject` add karein."
        )
        summary = f"SPOOFABLE ({domain}): SPF={'weak/missing' if spf_weak else 'present'}, DMARC policy={dmarc_policy}."
    else:
        how_sec = f"Strong Email Shield! {domain} par SPF ({spf_val[:40]}) aur DMARC p={dmarc_policy} properly enforced hai."
        summary = f"PROTECTED ({domain}): SPF + DMARC (p={dmarc_policy}) configured."

    pdf_finding = {
        "severity": "Info" if not spoofable else sev,
        "category": "Email Spoofing (SPF & DMARC)",
        "title_en": f"DNS Email Spoofing Audit ({domain})",
        "title_hi": f"Domain Email Spoofing Check ({domain})",
        "exact_location": entry_pt,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "SPF `-all` aur DMARC `p=reject` missing hone par phishers aapke official `@domain` naam se employees ya customers ko fake emails bhej kar inbox mein deliver kara sakte hain.",
        "safe_poc_command": f"curl -s -H 'Accept: application/dns-json' 'https://cloudflare-dns.com/dns-query?name=_dmarc.{domain}&type=TXT'",
        "live_proof_preview": entry_pt[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "email_spoof_check",
        "title": "Email Spoof & Phishing Shield (SPF/DMARC)",
        "severity": sev,
        "domain": domain,
        "resolved_ip": resolved_ip,
        "spoofable": spoofable,
        "spf_record": spf_val or "(MISSING)",
        "dmarc_record": dmarc_val or "(MISSING)",
        "dmarc_policy": dmarc_policy,
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 6. APK X-RAY STRINGS & ENDPOINT MAP EXTRACTOR
# ---------------------------------------------------------------------------
def run_apk_xray_strings(file_bytes: bytes, filename: str = "target.apk") -> dict:
    if not file_bytes or not zipfile.is_zipfile(io.BytesIO(file_bytes)):
        raise ValueError("Uploaded file is not a valid APK / ZIP package")

    urls: list[str] = []
    cloud_endpoints: list[str] = []
    exported_components: list[str] = []
    masked_secrets: list[dict] = []

    with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
        for name in zf.namelist():
            ln = name.lower()
            if ln == "androidmanifest.xml" or ln.endswith((".dex", ".json", ".properties", ".xml", ".js")):
                try:
                    raw = zf.read(name)[:1_800_000]
                except Exception:
                    continue
                ascii_runs = re.findall(rb"[ -~]{4,200}", raw)
                text = "\n".join(r.decode("ascii", errors="ignore") for r in ascii_runs)

                if ln == "androidmanifest.xml":
                    for flag in ("android:exported", "android:debuggable", "android:allowBackup", "usesCleartextTraffic", "scheme", "intent-filter"):
                        short_flag = flag.split(":")[-1]
                        if short_flag in text and flag not in exported_components:
                            exported_components.append(flag)

                for u in re.findall(r"https?://[a-zA-Z0-9.-]+(?:/[a-zA-Z0-9._/?=&%-]*)?", text):
                    if is_ignored_framework_url(u):
                        continue
                    if any(ck in u.lower() for ck in ("firebase", "supabase", "amazonaws.com", "s3.", "appspot.com", "storage.googleapis.com")):
                        if u[:140] not in cloud_endpoints and len(cloud_endpoints) < 12:
                            cloud_endpoints.append(u[:140])
                    elif u[:140] not in urls and len(urls) < 25:
                        urls.append(u[:140])

                for sf in scan_text_for_secrets(text[:250_000], f"{filename} -> {name}"):
                    if len(masked_secrets) < 10:
                        masked_secrets.append({
                            "title": sf.get("title_en", "Secret Pattern"),
                            "severity": sf.get("severity", "High"),
                            "location": sf.get("exact_location", name),
                            "masked": sf.get("masked_preview", "****"),
                            "extracted_evidence": sf.get("extracted_evidence", sf.get("masked_preview", "")),
                        })

    sev = (
        "Critical"
        if any(s["severity"] == "Critical" for s in masked_secrets)
        else ("High" if masked_secrets else ("Medium" if cloud_endpoints else ("Low" if urls else "Safe")))
    )

    fix_patch = (
        "<!-- 1. res/xml/network_security_config.xml (Disable Cleartext + Pin Production Leaf) -->\n"
        "<network-security-config>\n"
        "  <base-config cleartextTrafficPermitted=\"false\" />\n"
        "</network-security-config>\n\n"
        "# 2. proguard-rules.pro (R8 Obfuscation & Strip Debug Logs)\n"
        "-assumenosideeffects class android.util.Log { public static int d(...); public static int v(...); }\n"
        "-repackageclasses 'o'\n"
        "-allowaccessmodification"
    )

    entry_pt = f"{filename} -> AndroidManifest.xml & classes.dex ({len(urls)} URLs, {len(cloud_endpoints)} Cloud, {len(masked_secrets)} Keys)"
    how_sec = (
        f"{filename} ke APK X-Ray mein {len(urls)} API URLs, {len(cloud_endpoints)} Cloud endpoints aur {len(masked_secrets)} masked secret matches nikle. "
        "Hardcoded keys backend proxy mein shift karein, R8/ProGuard obfuscation ON rakhein, aur network_security_config.xml enforce karein."
    )
    summary = f"Extracted {len(urls)} API URL(s), {len(cloud_endpoints)} cloud endpoint(s), {len(exported_components)} manifest flags, {len(masked_secrets)} secret hit(s)."

    lit_ev = (
        f"URLs={', '.join(urls[:3]) or 'none'} | Cloud={', '.join(cloud_endpoints[:2]) or 'none'} | Secrets={', '.join(s.get('extracted_evidence', s['masked']) for s in masked_secrets[:2]) or '0'}"
    )
    pdf_finding = {
        "severity": "Info" if sev == "Safe" else sev,
        "category": "APK X-Ray String Map",
        "title_en": f"APK Endpoint & Secret X-Ray ({filename})",
        "title_hi": f"APK X-Ray Strings & Cloud Endpoint Map ({filename})",
        "exact_location": entry_pt,
        "exact_file_location": f"{filename} -> AndroidManifest.xml / classes.dex",
        "exact_entry_point": entry_pt,
        "extracted_evidence": lit_ev[:220],
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "APK file ko unzip/strings karke hackers sabse pehle hardcoded API URLs, Firebase/Supabase endpoints aur client keys nikal kar backend APIs probe karte hain.",
        "safe_poc_command": f"unzip -l '{filename}' | head -n 25",
        "live_proof_preview": lit_ev[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "apk_xray_strings",
        "title": "APK X-Ray Endpoints & Keys",
        "severity": sev,
        "filename": filename,
        "urls": urls,
        "cloud_endpoints": cloud_endpoints,
        "exported_components": exported_components,
        "masked_secrets": masked_secrets,
        "extracted_evidence": lit_ev[:220],
        "exact_file_location": f"{filename} -> AndroidManifest.xml / classes.dex",
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }
