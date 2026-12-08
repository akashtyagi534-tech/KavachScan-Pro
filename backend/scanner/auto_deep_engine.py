"""KavachScan Pro Max v3.6.0 — Autonomous Background Deep-Audit & Contextual Auto-Fix Engine.

Runs automatically inside website, APK/OBB, deep-hacker-xray, and 500-check audits
using concurrent httpx + asyncio.gather under strict SSRF (is_public_target) guards.
"""

from __future__ import annotations

import asyncio
import io
import json
import re
import zipfile
from datetime import datetime
from urllib.parse import urljoin, urlparse

import httpx

from scanner.hacker_eye import analyze_jwt_xray, probe_idor_access_control
from scanner.secrets_engine import scan_text_for_secrets
from scanner.web_auditor import is_public_target, normalize_url


# ---------------------------------------------------------------------------
# 1. TECH-STACK & WAPPALYZER-STYLE FINGERPRINTER
# ---------------------------------------------------------------------------
def fingerprint_tech_stack(
    headers_lower: dict[str, str],
    html: str,
    target_url: str,
    set_cookies: list[str] | None = None,
) -> dict:
    """Detect backend framework, frontend stack, CDN/WAF, and exposed version banners."""
    hl = {str(k).lower(): str(v) for k, v in (headers_lower or {}).items()}
    body_l = (html or "")[:250_000].lower()
    url_l = (target_url or "").lower()
    cookies_joined = " ; ".join(set_cookies or []).lower()

    backend: list[str] = []
    frontend: list[str] = []
    cdn_waf: list[str] = []
    exposed_banners: list[str] = []

    srv = hl.get("server", "")
    xpb = hl.get("x-powered-by", "")

    # Backend detection
    if "express" in xpb.lower():
        backend.append("Express")
    if "php" in xpb.lower() or "phpsessid" in cookies_joined:
        backend.append("PHP")
    if "laravel_session" in cookies_joined or "xsrf-token" in cookies_joined or "laravel" in body_l:
        backend.append("Laravel")
    if "csrftoken" in cookies_joined or "csrfmiddlewaretoken" in body_l or "__admin_media_prefix__" in body_l:
        backend.append("Django")
    if (
        "fastapi" in srv.lower()
        or "/openapi.json" in body_l
        or "swagger-ui" in body_l
        or ("uvicorn" in srv.lower())
    ):
        backend.append("FastAPI")
    if "jsessionid" in cookies_joined or "x-application-context" in hl or "whitelabel error page" in body_l:
        backend.append("Spring")
    if "asp.net" in xpb.lower() or "__viewstate" in body_l or "asp.net_sessionid" in cookies_joined:
        backend.append("ASP.NET")
    if not backend and "starlette" in srv.lower():
        backend.append("FastAPI")

    # Frontend detection
    if "_next/static" in body_l or "__next_data__" in body_l or "x-nextjs" in "".join(hl.keys()):
        frontend.append("Next.js")
    if "__vue__" in body_l or "data-v-" in body_l or "vue.runtime" in body_l:
        frontend.append("Vue")
    if "flutter_bootstrap.js" in body_l or "flutter.js" in body_l or "main.dart.js" in body_l or "flt-glass-pane" in body_l:
        frontend.append("Flutter Web")
    if (
        "data-reactroot" in body_l
        or "react-dom" in body_l
        or "__react" in body_l
        or "next.js" in [f.lower() for f in frontend]
    ):
        if "React" not in frontend:
            frontend.append("React")

    # CDN / Edge / WAF detection
    if "cf-ray" in hl or "cloudflare" in srv.lower():
        cdn_waf.append("Cloudflare")
    if "x-vercel-id" in hl or ".vercel.app" in url_l or "vercel" in srv.lower():
        cdn_waf.append("Vercel")
    if "x-railway" in "".join(hl.keys()) or ".up.railway.app" in url_l or "railway" in srv.lower():
        cdn_waf.append("Railway")
    if "x-amz-cf-id" in hl or "cloudfront" in srv.lower() or "amazonaws.com" in url_l:
        cdn_waf.append("AWS CloudFront")
    if "nginx" in srv.lower():
        cdn_waf.append("Nginx")
    elif "apache" in srv.lower():
        cdn_waf.append("Apache")

    # Exposed version banners (e.g. nginx/1.18.0, PHP/8.1.2, Express, Apache/2.4.52)
    for h_name in ("server", "x-powered-by", "x-aspnet-version"):
        val = hl.get(h_name, "").strip()
        if val and re.search(r"/\d+\.\d+", val):
            exposed_banners.append(f"{h_name}: {val[:60]}")

    # Build ordered concise display badges
    badges: list[str] = []
    for grp in (cdn_waf, backend, frontend):
        for item in grp:
            if item not in badges:
                badges.append(item)

    return {
        "backend": backend,
        "frontend": frontend,
        "cdn_waf": cdn_waf,
        "badges": badges[:6],
        "primary_backend": backend[0] if backend else "FastAPI",
        "primary_edge": cdn_waf[0] if cdn_waf else "Nginx",
        "exposed_banners": exposed_banners,
    }


# ---------------------------------------------------------------------------
# 2. STACK-TAILORED FIX GENERATORS (HEADERS, AUTH MIDDLEWARE, SECRET SHIELD)
# ---------------------------------------------------------------------------
def build_stack_header_configs(stack_info: dict, host: str) -> str:
    """Generate consolidated Nginx, Apache, and Cloudflare security header hardening configs."""
    edge = (stack_info or {}).get("primary_edge", "Nginx")
    nginx_block = (
        "# [Nginx] Security Headers, CORS Lock & Version Masking (/etc/nginx/conf.d/security.conf)\n"
        "server_tokens off;\n"
        "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;\n"
        f"add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none'\" always;\n"
        "add_header X-Frame-Options \"DENY\" always;\n"
        "add_header X-Content-Type-Options \"nosniff\" always;\n"
        "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
        "add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;"
    )
    apache_block = (
        "# [Apache .htaccess / httpd.conf] Hardening Rules\n"
        "ServerTokens Prod\n"
        "ServerSignature Off\n"
        "<IfModule mod_headers.c>\n"
        "  Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\n"
        "  Header always set X-Frame-Options \"DENY\"\n"
        "  Header always set X-Content-Type-Options \"nosniff\"\n"
        "  Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n"
        "  Header always set Content-Security-Policy \"default-src 'self'; frame-ancestors 'none'\"\n"
        "</IfModule>"
    )
    cf_block = (
        f"# [Cloudflare] Rules -> Transform Rules -> Modify Response Header ({host})\n"
        "1. Strict-Transport-Security = max-age=31536000; includeSubDomains; preload\n"
        "2. Content-Security-Policy   = default-src 'self'; frame-ancestors 'none'; object-src 'none'\n"
        "3. X-Frame-Options           = DENY\n"
        "4. X-Content-Type-Options    = nosniff\n"
        "5. SSL/TLS Mode = Full (Strict) + Minimum TLS 1.2"
    )
    if edge == "Cloudflare":
        return f"{cf_block}\n\n{nginx_block}\n\n{apache_block}"
    if edge == "Apache":
        return f"{apache_block}\n\n{nginx_block}\n\n{cf_block}"
    return f"{nginx_block}\n\n{apache_block}\n\n{cf_block}"


def build_stack_auth_fix(stack_info: dict, host: str) -> str:
    """Return stack-specific JWT verification + object-level ownership (IDOR) guard code."""
    be = (stack_info or {}).get("primary_backend", "FastAPI")
    if be in ("Express",):
        return (
            f"// [Node.js / Express] Strict JWT Verify + IDOR Ownership Guard ({host})\n"
            "import jwt from 'jsonwebtoken';\n"
            "export function requireAuthAndOwner(req, res, next) {\n"
            "  const tok = (req.headers.authorization || '').replace(/^Bearer\\s+/i, '');\n"
            "  if (!tok) return res.status(401).json({ error: 'Missing token' });\n"
            "  try {\n"
            "    const user = jwt.verify(tok, process.env.JWT_SECRET, { algorithms: ['HS256'] });\n"
            "    req.user = user;\n"
            "    return next();\n"
            "  } catch { return res.status(401).json({ error: 'Invalid/expired JWT' }); }\n"
            "}\n"
            "// Inside route handler:\n"
            "// const row = await db.findOrder(req.params.id);\n"
            "// if (!row || row.ownerId !== req.user.sub) return res.status(403).json({ error: 'Forbidden' });"
        )
    if be in ("Laravel", "PHP"):
        return (
            f"<?php\n// [PHP / Laravel] Strict JWT + Resource Ownership Policy ({host})\n"
            "$record = Order::findOrFail($id);\n"
            "if ($record->user_id !== $request->user()->id && !$request->user()->is_admin) {\n"
            "    abort(403, 'IDOR Blocked: Ownership verification failed');\n"
            "}\n"
            "// Enforce Firebase\\JWT\\JWT::decode($token, new Key(getenv('JWT_SECRET'), 'HS256'));\n"
            "?>"
        )
    if be == "Django":
        return (
            f"# [Django / DRF] Object-Level Permission Guard ({host})\n"
            "from rest_framework.permissions import BasePermission\n"
            "class IsOwnerOrAdmin(BasePermission):\n"
            "    def has_object_permission(self, request, view, obj):\n"
            "        return bool(request.user and request.user.is_authenticated and (obj.owner_id == request.user.id or request.user.is_staff))"
        )
    # Default: FastAPI / Python
    return (
        f"# [FastAPI / Python] Strict JWT Verify (No alg=none) + IDOR Ownership Lock ({host})\n"
        "import os, jwt\n"
        "from fastapi import Depends, Header, HTTPException\n\n"
        "def verify_jwt_and_owner(resource_owner_id: str, authorization: str = Header(default='')):\n"
        "    if not authorization.startswith('Bearer '):\n"
        "        raise HTTPException(status_code=401, detail='Unauthorized')\n"
        "    token = authorization.split(' ', 1)[1]\n"
        "    claims = jwt.decode(token, os.environ['JWT_SECRET'], algorithms=['HS256'], options={'require': ['exp', 'sub']})\n"
        "    if str(claims.get('sub')) != str(resource_owner_id) and claims.get('role') != 'master_admin':\n"
        "        raise HTTPException(status_code=403, detail='IDOR Blocked: Ownership mismatch')\n"
        "    return claims"
    )


def build_secret_shield_snippet() -> str:
    """Hardened .gitignore + gitleaks pre-commit hook to prevent secret commits."""
    return (
        "# === .gitignore (Secret-Shield Hardening) ===\n"
        ".env\n"
        ".env.*\n"
        "*.pem\n"
        "*.key\n"
        "*.jks\n"
        "*.keystore\n"
        "google-services.json\n"
        "firebase*.json\n"
        "secrets.json\n\n"
        "# === .pre-commit-config.yaml (Automated Secret Blocker) ===\n"
        "repos:\n"
        "  - repo: https://github.com/gitleaks/gitleaks\n"
        "    rev: v8.21.2\n"
        "    hooks:\n"
        "      - id: gitleaks"
    )


def generate_certin_playbook(
    target_name: str,
    tech_badges: list[str],
    findings: list[dict],
) -> dict:
    """Generate a tailored CERT-In 6-Hour Incident Response Playbook for India DPDP / CERT-In compliance."""
    crit_titles = [
        str(f.get("title_en") or f.get("category") or "Security Issue")
        for f in findings
        if f.get("severity") in ("Critical", "High")
    ][:5]
    stack_str = " • ".join(tech_badges) if tech_badges else "Web / API / Mobile Application"
    affected_str = "; ".join(crit_titles) if crit_titles else "Proactive Security Baseline Audit"
    now_utc = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    playbook_text = (
        f"CERT-IN 6-HOUR INCIDENT RESPONSE PLAYBOOK (v3.6.0)\n"
        f"Target: {target_name} | Stack: {stack_str}\n"
        f"Generated: {now_utc}\n"
        f"Priority Scope: {affected_str}\n\n"
        "1. [T + 00 min] Immediate Containment & Credential Rotation\n"
        "   - Revoke & rotate any exposed API tokens, Razorpay/Stripe live keys, AWS keys, and DB passwords.\n"
        "   - Restrict public /.env, /.git, /swagger.json, /docs, or open GraphQL introspection at Nginx/Cloudflare edge.\n"
        "2. [T + 60 min] Session Invalidation & Authorization Lock\n"
        "   - Rotate JWT signing secrets to invalidate hijacked sessions; enforce exp + HS256/RS256 verification.\n"
        "   - Apply server-side ownership checks on ID routes to close IDOR exposure.\n"
        "3. [T + 120 min] Forensic Evidence & 180-Day Log Preservation (CERT-In Directions 28.04.2022)\n"
        "   - Snapshot reverse-proxy, WAF, CloudTrail, DB audit, and authentication logs into immutable read-only storage.\n"
        "   - Preserve timestamps in NTP/IST synchronized format for >= 180 days as mandated in India.\n"
        "4. [T + 240 min] Mandatory 6-Hour CERT-In Notification Window\n"
        "   - If confirmed unauthorized access, data exfiltration, or credential compromise occurred:\n"
        "     Report within 6 hours to incident@cert-in.org.in (Helpdesk: +91-11-22902657 / https://www.cert-in.org.in).\n"
        "   - Include: Incident category, affected asset/domain, detected IOC/timestamps, containment steps taken.\n"
        "5. [T + 360 min] Verification & Clean Re-Scan\n"
        "   - Deploy hardened headers, gitleaks pre-commit hook, and Android network_security_config.xml.\n"
        "   - Run KavachScan Re-Scan to confirm 100/100 score before public sign-off."
    )
    return {
        "target_name": target_name,
        "stack_summary": stack_str,
        "generated_at_utc": now_utc,
        "critical_high_count": sum(1 for f in findings if f.get("severity") in ("Critical", "High")),
        "affected_items": crit_titles,
        "playbook_text": playbook_text,
    }


# ---------------------------------------------------------------------------
# 3. CONCURRENT BACKGROUND WEB AUDIT (CORS REFLECTION, COOKIES, GRAPHQL, JWT, IDOR)
# ---------------------------------------------------------------------------
def _audit_set_cookies(set_cookies: list[str], target_url: str, stack_info: dict, host: str) -> list[dict]:
    findings: list[dict] = []
    if not set_cookies:
        return findings
    is_https = target_url.startswith("https://")
    auth_fix = build_stack_auth_fix(stack_info, host)
    weak_cookies: list[str] = []
    session_needs_host_prefix = False

    for raw_ck in set_cookies[:8]:
        parts = [p.strip() for p in raw_ck.split(";") if p.strip()]
        if not parts:
            continue
        name_val = parts[0]
        cname = name_val.split("=", 1)[0].strip()
        flags_l = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
        missing = []
        if "httponly" not in flags_l:
            missing.append("HttpOnly")
        if is_https and "secure" not in flags_l:
            missing.append("Secure")
        if "samesite" not in flags_l:
            missing.append("SameSite")
        is_auth_cookie = any(k in cname.lower() for k in ("sess", "sid", "auth", "token", "jwt", "laravel", "csrf", "id"))
        if is_auth_cookie and is_https and not cname.startswith("__Host-"):
            session_needs_host_prefix = True
        if missing:
            weak_cookies.append(f"{cname} (missing {', '.join(missing)})")

    if weak_cookies:
        joined = "; ".join(weak_cookies[:4])
        prefix_hint = " Use __Host- prefix for session cookies." if session_needs_host_prefix else ""
        fix_code = (
            f"# Hardened Cookie Flags ({stack_info.get('primary_backend', 'Backend')} / {stack_info.get('primary_edge', 'Edge')})\n"
            "Set-Cookie: __Host-session=<TOKEN>; Path=/; HttpOnly; Secure; SameSite=Strict\n\n"
            f"{auth_fix}"
        )
        findings.append({
            "severity": "Medium",
            "category": "Session Cookie Hardening",
            "title_en": f"Insecure Set-Cookie Flags Detected ({joined})",
            "title_hi": f"Session Cookie mein suraksha flags (HttpOnly/Secure/SameSite) missing hain ({joined})",
            "exact_location": f"{target_url} [Set-Cookie]",
            "masked_preview": joined[:100],
            "attack_risk_en": f"Cookies missing HttpOnly/Secure/SameSite can be stolen via XSS or sent in CSRF requests.{prefix_hint}",
            "attack_risk_hi": "HttpOnly aur SameSite flag na hone se XSS ya CSRF ke zariye session cookie chori ho sakti hai.",
            "voice_narration_hi": "Savdhaan! Aapki website ki login cookie mein HttpOnly ya SameSite security flag missing hai. Niche diye Set-Cookie patch se session lock karein.",
            "remediation_code": fix_code,
            "fix_code": fix_code,
        })
    return findings


def _parse_set_cookies(headers: httpx.Headers) -> list[str]:
    try:
        vals = headers.get_list("set-cookie", split_commas=False)
        if vals:
            return vals
    except Exception:
        pass
    single = headers.get("set-cookie")
    return [single] if single else []


async def run_auto_web_deep_audit(
    target_url: str,
    headers_lower: dict[str, str] | None = None,
    html: str = "",
    set_cookies: list[str] | None = None,
    existing_findings: list[dict] | None = None,
    extracted_urls: list[str] | None = None,
    auth_headers: dict[str, str] | None = None,
) -> dict:
    """Run all autonomous v3.6.0 web deep checks concurrently under strict SSRF and <7s deadline."""
    norm_url = normalize_url(target_url)
    allowed, _, _ = is_public_target(norm_url)
    base_findings = list(existing_findings or [])
    ext_urls = list(extracted_urls or [])
    parsed = urlparse(norm_url)
    host = parsed.hostname or norm_url

    hl = {str(k).lower(): str(v) for k, v in (headers_lower or {}).items()}
    cookies_list = list(set_cookies or [])
    new_findings: list[dict] = []
    discovered_jwts: list[str] = []
    candidate_idor_eps: list[str] = []

    if not allowed:
        stack_info = fingerprint_tech_stack(hl, html, norm_url, cookies_list)
        all_findings, playbook = enrich_findings_and_report(norm_url, base_findings, stack_info, is_apk=False)
        return {
            "findings": all_findings,
            "stack_info": stack_info,
            "certin_playbook": playbook,
            "extra_telemetry": {},
        }

    req_hdrs = {"User-Agent": "KavachScan-AutoDeep/3.6"}
    if auth_headers:
        for k, v in auth_headers.items():
            req_hdrs[str(k)] = str(v)

    async def _collect_all():
        nonlocal hl, html, cookies_list
        async with httpx.AsyncClient(timeout=4.5, follow_redirects=True, verify=False) as client:
            if not hl and not html:
                try:
                    main_r = await client.get(norm_url, headers=req_hdrs)
                    hl = {k.lower(): v for k, v in main_r.headers.items()}
                    html = main_r.text[:250_000]
                    cookies_list = _parse_set_cookies(main_r.headers)
                except Exception:
                    pass

            stack_info = fingerprint_tech_stack(hl, html, norm_url, cookies_list)
            edge_cfg = build_stack_header_configs(stack_info, host)
            auth_fix = build_stack_auth_fix(stack_info, host)

            # Exposed server version banner check
            if stack_info.get("exposed_banners"):
                banners = ", ".join(stack_info["exposed_banners"][:3])
                new_findings.append({
                    "severity": "Low",
                    "category": "Server Banner Disclosure",
                    "title_en": f"Framework / Server Version Banner Exposed ({banners})",
                    "title_hi": f"Server ya Framework ka exact version header mein dikh raha hai ({banners})",
                    "exact_location": f"{norm_url} [Response Headers]",
                    "masked_preview": banners,
                    "attack_risk_en": "Detailed software version banners help attackers match known CVEs quickly.",
                    "attack_risk_hi": "Exact software version dikhne se attackers target-specific CVEs dhoondh sakte hain.",
                    "remediation_code": edge_cfg,
                    "fix_code": edge_cfg,
                })

            # Cookie flags check
            new_findings.extend(_audit_set_cookies(cookies_list, norm_url, stack_info, host))

            # Concurrent background probes: CORS reflection, GraphQL introspection, OpenAPI/Swagger numeric routes
            evil_origin = "https://untrusted-audit-check.example"

            async def check_cors_reflection():
                try:
                    r = await client.get(norm_url, headers={**req_hdrs, "Origin": evil_origin})
                    acao = r.headers.get("access-control-allow-origin", "")
                    acac = r.headers.get("access-control-allow-credentials", "").lower() == "true"
                    if acao == evil_origin:
                        sev = "High" if acac else "Medium"
                        fix = (
                            f"# Reject untrusted origins & disable credentials reflection\n"
                            f"{edge_cfg}\n\n{auth_fix}"
                        )
                        new_findings.append({
                            "severity": sev,
                            "category": "CORS Origin Reflection",
                            "title_en": f"CORS Reflects Arbitrary Origin Header ({'With Credentials!' if acac else 'Open Reflection'})",
                            "title_hi": "CORS Policy kisi bhi anjaan Origin header ko reflect kar rahi hai",
                            "exact_location": f"{norm_url} [Origin Reflection]",
                            "masked_preview": f"ACAO={acao} | Credentials={acac}",
                            "attack_risk_en": "Any third-party origin may read cross-origin API responses directly in victim browsers.",
                            "attack_risk_hi": "Anjaan website ke origin ko allow karne se user ka API data bahar leak ho sakta hai.",
                            "voice_narration_hi": "High risk! Website ki CORS policy kisi bhi anjaan Origin ko reflect kar rahi hai. Strict allowlist lagao.",
                            "remediation_code": fix,
                            "fix_code": fix,
                        })
                        return True
                except Exception:
                    pass
                return False

            async def check_graphql_introspection():
                gql_query = {"query": "{__schema{queryType{name}}}"}
                for gp in ("/graphql", "/api/graphql"):
                    g_url = urljoin(norm_url, gp)
                    try:
                        gr = await client.post(g_url, json=gql_query, headers=req_hdrs)
                        if gr.status_code == 200 and "__schema" in gr.text and "queryType" in gr.text:
                            fix = (
                                "# Disable GraphQL Introspection in Production\n"
                                "# FastAPI/Strawberry or Graphene: GraphQL(schema, graphql_ide=None)\n"
                                "# Apollo/Express: new ApolloServer({ schema, introspection: false })\n\n"
                                f"{auth_fix}"
                            )
                            new_findings.append({
                                "severity": "Medium",
                                "category": "GraphQL Introspection Open",
                                "title_en": f"GraphQL Introspection Enabled in Production ({gp})",
                                "title_hi": f"Production mein GraphQL Schema Introspection ({gp}) khula hai",
                                "exact_location": g_url,
                                "masked_preview": "__schema.queryType exposed via POST",
                                "attack_risk_en": "Open introspection maps every internal mutation, type, and sensitive admin field.",
                                "attack_risk_hi": "GraphQL introspection khula rehne se poora database aur API schema bahar se dikh jata hai.",
                                "voice_narration_hi": f"Savdhaan! {gp} endpoint par GraphQL introspection chalu hai, jisse saare mutations dikh rahe hain.",
                                "remediation_code": fix,
                                "fix_code": fix,
                            })
                            return True
                    except Exception:
                        continue
                return False

            async def check_swagger_routes():
                nonlocal candidate_idor_eps
                for sp in ("/openapi.json", "/swagger.json", "/v3/api-docs"):
                    s_url = urljoin(norm_url, sp)
                    try:
                        sr = await client.get(s_url, headers=req_hdrs)
                        if sr.status_code == 200 and ('"paths"' in sr.text or '"openapi"' in sr.text or '"swagger"' in sr.text):
                            try:
                                doc = sr.json()
                                for route_path in list((doc.get("paths") or {}).keys())[:30]:
                                    full_r = urljoin(norm_url, route_path.replace("{id}", "101").replace("{user_id}", "101"))
                                    if full_r not in ext_urls:
                                        ext_urls.append(full_r[:120])
                                    if ("{" in route_path or "/1" in route_path) and len(candidate_idor_eps) < 3:
                                        candidate_idor_eps.append(full_r)
                            except Exception:
                                pass
                            return True
                    except Exception:
                        continue
                return False

            cors_refl, gql_open, swagger_open = await asyncio.gather(
                check_cors_reflection(),
                check_graphql_introspection(),
                check_swagger_routes(),
                return_exceptions=True,
            )

            # Collect JWTs & numeric resource endpoints from auth headers + HTML + extracted URLs
            jwt_rx = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
            raw_sources = "\n".join([html[:120_000], json.dumps(req_hdrs), " ; ".join(cookies_list)])
            for jm in jwt_rx.findall(raw_sources):
                if jm not in discovered_jwts and len(discovered_jwts) < 2:
                    discovered_jwts.append(jm)

            for tok in discovered_jwts:
                j_res = analyze_jwt_xray(tok)
                if j_res.get("highest_severity") in ("Critical", "High"):
                    top_risks = "; ".join(r["title"] for r in (j_res.get("risks") or [])[:3])
                    new_findings.append({
                        "severity": j_res["highest_severity"],
                        "category": "JWT Authentication Security",
                        "title_en": f"JWT Claim / Signature Weakness Detected ({top_risks[:70]})",
                        "title_hi": f"JWT Token mein kamzori mili: {top_risks[:70]}",
                        "exact_location": f"{norm_url} [Bearer JWT]",
                        "masked_preview": f"alg={j_res.get('algorithm')} | risks={len(j_res.get('risks') or [])}",
                        "attack_risk_en": top_risks,
                        "attack_risk_hi": j_res.get("voice_narration_hi", "JWT token verify fail ya weak claims dikhe hain."),
                        "voice_narration_hi": j_res.get("voice_narration_hi", ""),
                        "remediation_code": f"{auth_fix}\n\n{j_res.get('fix_patch', '')}",
                        "fix_code": f"{auth_fix}\n\n{j_res.get('fix_patch', '')}",
                    })

            # Find resource ID routes in HTML/URLs if not found via OpenAPI
            id_rx = re.compile(r"/(?:user|users|order|orders|invoice|account|profile|item)s?/[0-9a-fA-F-]{1,36}", re.I)
            for src_u in ext_urls + id_rx.findall(html[:120_000]):
                full_ep = urljoin(norm_url, src_u) if not str(src_u).startswith("http") else str(src_u)
                if full_ep not in candidate_idor_eps and id_rx.search(full_ep) and len(candidate_idor_eps) < 3:
                    candidate_idor_eps.append(full_ep)

            idor_vuln_count = 0
            if candidate_idor_eps:
                idor_out = await probe_idor_access_control(
                    norm_url,
                    auth_headers=auth_headers,
                    candidate_endpoints=candidate_idor_eps[:3],
                )
                idor_vuln_count = int(idor_out.get("vulnerable_count", 0))
                if idor_vuln_count > 0:
                    first_vuln = next((r for r in idor_out.get("results", []) if r.get("vulnerable")), {})
                    new_findings.append({
                        "severity": "Critical",
                        "category": "Broken Object Level Auth (IDOR)",
                        "title_en": f"Unauthenticated / Adjacent ID Access on {first_vuln.get('endpoint', norm_url)}",
                        "title_hi": "IDOR Khatra! Bina ownership verification ke adjacent object ID khul raha hai",
                        "exact_location": str(first_vuln.get("endpoint", norm_url)),
                        "masked_preview": f"Status={first_vuln.get('status')} | {first_vuln.get('note', '')[:70]}",
                        "attack_risk_en": "Changing numeric/UUID resource IDs without ownership checks leaks other users' private records.",
                        "attack_risk_hi": "URL mein user ya order ID badal kar dusre users ka private data dekha jaa sakta hai.",
                        "voice_narration_hi": idor_out.get("voice_narration_hi", ""),
                        "remediation_code": auth_fix,
                        "fix_code": auth_fix,
                    })

            # Upgrade header findings' remediation_code to unified multi-stack Nginx/Apache/Cloudflare snippets
            for bf in base_findings:
                cat_l = str(bf.get("category", "")).lower()
                if "header" in cat_l or "cors" in cat_l or "insecure protocol" in cat_l:
                    bf["remediation_code"] = edge_cfg
                    bf["fix_code"] = edge_cfg

            return {
                "stack_info": stack_info,
                "extra_telemetry": {
                    "cors_reflection": cors_refl is True,
                    "cookie_insecure": any(f.get("category") == "Session Cookie Hardening" for f in new_findings),
                    "open_graphql": gql_open is True,
                    "open_swagger": swagger_open is True,
                    "idor_open": idor_vuln_count > 0,
                    "jwt_detected": len(discovered_jwts) > 0,
                    "server_banner": bool(stack_info.get("exposed_banners")),
                },
            }

    try:
        collected = await asyncio.wait_for(_collect_all(), timeout=6.5)
    except Exception:
        stack_info = fingerprint_tech_stack(hl, html, norm_url, cookies_list)
        collected = {"stack_info": stack_info, "extra_telemetry": {}}

    # Deduplicate findings cleanly by (title_en, exact_location)
    seen = {(str(f.get("title_en", "")), str(f.get("exact_location", ""))) for f in base_findings}
    for nf in new_findings:
        key = (str(nf.get("title_en", "")), str(nf.get("exact_location", "")))
        if key not in seen:
            seen.add(key)
            base_findings.append(nf)

    all_findings, playbook = enrich_findings_and_report(
        norm_url,
        base_findings,
        collected["stack_info"],
        is_apk=False,
    )
    stack_walkthroughs = build_tech_stack_walkthroughs(
        collected["stack_info"].get("badges") or [],
        norm_url,
        host,
    )
    return {
        "findings": all_findings,
        "stack_info": collected["stack_info"],
        "tech_stack_walkthroughs": stack_walkthroughs,
        "certin_playbook": playbook,
        "extra_telemetry": collected["extra_telemetry"],
        "extracted_urls": ext_urls,
    }


# ---------------------------------------------------------------------------
# 4. AUTONOMOUS APK/OBB WEBVIEW, AD-SDK & NETWORK SECURITY HARDENING ENGINE
# ---------------------------------------------------------------------------
AD_TRACKER_SDKS: list[tuple[str, str]] = [
    ("com.google.android.gms.ads", "Google AdMob"),
    ("com.facebook.ads", "Meta Audience Network"),
    ("com.appsflyer", "AppsFlyer Attribution"),
    ("com.adjust.sdk", "Adjust Tracker"),
    ("io.branch", "Branch DeepLink Tracker"),
    ("com.unity3d.ads", "Unity Ads"),
    ("com.onesignal", "OneSignal Push SDK"),
    ("com.mixpanel", "Mixpanel Analytics"),
    ("com.clevertap", "CleverTap SDK"),
]


def _build_custom_android_nsc_and_proguard(api_urls: list[str], filename: str) -> str:
    hosts: list[str] = []
    for u in api_urls[:10]:
        h = urlparse(u).hostname
        if h and h not in hosts and not re.match(r"^\d+\.\d+\.\d+\.\d+$", h):
            hosts.append(h)
    if not hosts:
        hosts = ["api.yourdomain.com"]
    domain_tags = "\n".join(f"        <domain includeSubdomains=\"true\">{h}</domain>" for h in hosts[:3])
    return (
        f"<!-- Custom res/xml/network_security_config.xml for {filename} -->\n"
        "<network-security-config>\n"
        "    <base-config cleartextTrafficPermitted=\"false\">\n"
        "        <trust-anchors><certificates src=\"system\" /></trust-anchors>\n"
        "    </base-config>\n"
        "    <domain-config cleartextTrafficPermitted=\"false\">\n"
        f"{domain_tags}\n"
        "        <pin-set expiration=\"2027-12-31\">\n"
        "            <pin digest=\"SHA-256\">REPLACE_WITH_PRODUCTION_LEAF_SPKI_SHA256=</pin>\n"
        "        </pin-set>\n"
        "    </domain-config>\n"
        "</network-security-config>\n\n"
        "# === proguard-rules.pro (R8 Obfuscation & Strip Debug Logs) ===\n"
        "-assumenosideeffects class android.util.Log {\n"
        "    public static int d(...);\n"
        "    public static int v(...);\n"
        "}\n"
        "-keepattributes SourceFile,LineNumberTable\n"
        "-renamesourcefileattribute SourceFile"
    )


def run_auto_apk_deep_audit(
    file_bytes: bytes,
    filename: str,
    existing_findings: list[dict] | None = None,
    xray_modules: dict | None = None,
) -> dict:
    """Enrich APK/OBB audit with WebView JS bridge check, Ad/Tracker SDK detection, custom NSC/ProGuard & CERT-In Playbook."""
    findings = list(existing_findings or [])
    xm = dict(xray_modules or {})
    rev = dict(xm.get("reverse_engineering") or {})
    origin = dict(xm.get("server_origin") or {})
    ext_urls = list(rev.get("extracted_api_urls") or [])
    flags = list(rev.get("manifest_flags") or [])

    custom_nsc_proguard = _build_custom_android_nsc_and_proguard(ext_urls, filename)
    tracker_sdks: list[str] = []
    webview_issues: list[str] = []

    if zipfile.is_zipfile(io.BytesIO(file_bytes)):
        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
                sample_blobs: list[str] = []
                for m in zf.namelist():
                    lm = m.lower()
                    if lm == "androidmanifest.xml" or lm.endswith(".dex") or "libapp.so" in lm:
                        try:
                            raw = zf.read(m)[:2_500_000]
                            ascii_runs = re.findall(rb"[ -~]{5,180}", raw)
                            sample_blobs.append("\n".join(r.decode("ascii", errors="ignore") for r in ascii_runs))
                        except Exception:
                            continue
                combined = "\n".join(sample_blobs)

                # WebView JavaScript / File Access Bridge Risk
                if "addJavascriptInterface" in combined:
                    webview_issues.append("WebView.addJavascriptInterface JS-to-Native Bridge")
                if "setAllowUniversalAccessFromFileURLs" in combined or "setAllowFileAccessFromFileURLs" in combined:
                    webview_issues.append("WebView File URL Universal Access")
                if "setJavaScriptEnabled" in combined and "shouldOverrideUrlLoading" not in combined:
                    webview_issues.append("WebView JavaScript Enabled without URL Allowlist Guard")

                # Third-party Ad / Tracker SDK detection
                for sig, label in AD_TRACKER_SDKS:
                    if sig in combined and label not in tracker_sdks:
                        tracker_sdks.append(label)
        except Exception:
            pass

    if webview_issues:
        wv_text = ", ".join(webview_issues[:3])
        webview_fix = (
            "// Safe Android WebView Hardening\n"
            "webView.settings.allowFileAccess = false\n"
            "webView.settings.allowUniversalAccessFromFileURLs = false\n"
            "// Validate origin before invoking @JavascriptInterface methods\n\n"
            f"{custom_nsc_proguard}"
        )
        findings.append({
            "severity": "High",
            "category": "Android WebView Security",
            "title_en": f"Unsafe Android WebView Configuration ({wv_text[:70]})",
            "title_hi": f"APK ke WebView mein asurakshit JS Bridge / File Access setting mili ({wv_text[:60]})",
            "exact_location": f"{filename} -> classes.dex [WebView]",
            "masked_preview": wv_text[:100],
            "attack_risk_en": "Untrusted URLs loaded inside WebView can invoke @JavascriptInterface bridges or read local app files.",
            "attack_risk_hi": "Agar WebView mein external page khulta hai toh JS bridge ke zariye app functions trigger ho sakte hain.",
            "voice_narration_hi": f"Savdhaan! {filename} mein WebView JavaScript bridge ya file access enabled mila hai. WebView domain allowlist lagayein.",
            "remediation_code": webview_fix,
            "fix_code": webview_fix,
        })

    if len(tracker_sdks) >= 3:
        sdk_joined = ", ".join(tracker_sdks[:6])
        sdk_fix = (
            "<!-- Audit & Strip Unnecessary Third-Party Tracker SDKs & Merged Permissions -->\n"
            "<uses-permission android:name=\"com.google.android.gms.permission.AD_ID\" tools:node=\"remove\"/>\n\n"
            f"{custom_nsc_proguard}"
        )
        findings.append({
            "severity": "Low",
            "category": "Third-Party Ad/Tracker SDKs",
            "title_en": f"{len(tracker_sdks)} Ad / Tracking SDKs Embedded ({sdk_joined})",
            "title_hi": f"APK mein {len(tracker_sdks)} Third-Party Ad/Analytics Tracker SDKs mile ({sdk_joined})",
            "exact_location": f"{filename} -> classes.dex / Manifest",
            "masked_preview": sdk_joined[:100],
            "attack_risk_en": "Excessive third-party SDKs collect device identifiers and widen DPDP Act / Play Data Safety scope.",
            "attack_risk_hi": "Zyada tracker SDKs hone se user metadata share hota hai aur compliance risk badhta hai.",
            "remediation_code": sdk_fix,
            "fix_code": sdk_fix,
        })

    # Attach custom network_security_config + ProGuard snippet to manifest / pinning findings
    for f in findings:
        cat_l = str(f.get("category", "")).lower()
        if any(k in cat_l for k in ("network security", "ssl pinning", "manifest", "native binary", "staging")):
            cur = str(f.get("remediation_code") or "")
            if "network-security-config" not in cur:
                f["remediation_code"] = f"{cur}\n\n{custom_nsc_proguard}".strip()

    tech_stack = list(origin.get("tech_stack") or [])
    for sdk in tracker_sdks[:3]:
        if sdk not in tech_stack:
            tech_stack.append(sdk)
    if tracker_sdks:
        flags.append(f"SDKs: {', '.join(tracker_sdks[:4])}")

    rev["manifest_flags"] = flags
    rev["tracker_sdks"] = tracker_sdks
    rev["webview_risks"] = webview_issues
    origin["tech_stack"] = tech_stack
    xm["reverse_engineering"] = rev
    xm["server_origin"] = origin
    xm["android_hardening_pack"] = {
        "network_security_config_and_proguard": custom_nsc_proguard,
    }

    stack_info = {
        "badges": (tech_stack or ["Android APK"])[:6],
        "primary_backend": "Android",
        "primary_edge": "OkHttp / NSC",
    }
    enriched_findings, playbook = enrich_findings_and_report(
        filename,
        findings,
        stack_info,
        is_apk=True,
    )
    stack_walkthroughs = build_tech_stack_walkthroughs(
        stack_info["badges"],
        filename,
        filename,
    )
    xm["tech_stack_badges"] = stack_info["badges"]
    xm["tech_stack_walkthroughs"] = stack_walkthroughs
    xm["certin_playbook"] = playbook
    return {
        "findings": enriched_findings,
        "xray_modules": xm,
        "stack_info": stack_info,
        "tech_stack_walkthroughs": stack_walkthroughs,
        "certin_playbook": playbook,
        "extra_telemetry": {
            "apk_webview_js": bool(webview_issues),
            "apk_ad_sdks": len(tracker_sdks) >= 3,
        },
    }


def _format_walkthrough(s1: str, s2: str, s3: str, s4: str) -> tuple[dict, str]:
    obj = {
        "step_1_entry": s1,
        "step_2_overpass": s2,
        "step_3_impact": s3,
        "step_4_lock": s4,
    }
    txt = (
        f"Step 1 (Entry Point): {s1}\n"
        f"Step 2 (Kaise Overpass / Bypass Hoga): {s2}\n"
        f"Step 3 (Final Impact): {s3}\n"
        f"Step 4 (Kaise Lock Karein): {s4}"
    )
    return obj, txt


def build_tech_stack_walkthroughs(
    tech_badges: list[str],
    target_name: str,
    host: str,
) -> list[dict]:
    """Build structured 4-step Hinglish attack & bypass walkthroughs for every detected stack/WAF badge."""
    items: list[dict] = []
    seen: set[str] = set()
    for raw_b in tech_badges or []:
        badge = str(raw_b).strip()
        if not badge or badge in seen:
            continue
        seen.add(badge)
        bl = badge.lower()
        if "cloudflare" in bl:
            obj, txt = _format_walkthrough(
                f"External requests pehle Cloudflare CDN edge se hokar '{host}' ke backend origin tak aati hain.",
                "Agar Origin Server ka real IP historical DNS records, MX/SPF mail records, ya non-proxied subdomains (direct/dev/cpanel) se discover ho jaye aur origin server firewall par port 80/443 har IP ke liye khula ho, toh seedhe Origin IP par requests bhejkar Cloudflare WAF, rate-limit aur DDoS filter ko overpass kiya ja sakta hai.",
                "Cloudflare shield bypass hone par unauthenticated API abuse, credential stuffing aur direct origin saturation ka khatra ban jata hai.",
                "Origin firewall (UFW / Cloud Security Group) par SIRF Cloudflare official IPv4/IPv6 ranges allow karo aur Authenticated Origin Pulls (mTLS) ON karo.",
            )
            fix = (
                "# Cloudflare Origin Lockdown (UFW + Nginx Authenticated Origin Pull)\n"
                "# 1. Firewall: Allow ONLY Cloudflare IP ranges on ports 80/443 & block public 0.0.0.0/0 direct access\n"
                "# 2. Nginx mTLS verify:\n"
                "ssl_client_certificate /etc/ssl/certs/cloudflare-origin-pull.pem;\n"
                "ssl_verify_client on;"
            )
        elif "aws" in bl or "cloudfront" in bl:
            obj, txt = _format_walkthrough(
                f"'{host}' CloudFront CDN / AWS edge ke peeche S3 buckets aur ELB/EC2 origin run karta hai.",
                "Agar custom origin header missing ho ya S3 bucket par Block Public Access off ho, toh direct ELB/S3 hostname resolve karke CloudFront WAF rules overpass kiye ja sakte hain.",
                "WAF filtering bypass aur misconfigured S3 storage se private artifacts expose ho sakte hain.",
                "S3 par Origin Access Control (OAC) lagao, origin SG ko CloudFront prefix list tak limit karo, aur secret X-Origin-Verify header check karo.",
            )
            fix = "# AWS CloudFront Origin Lock: Enable S3 OAC + verify X-Origin-Verify custom header on ALB/Nginx."
        elif "nginx" in bl or "apache" in bl or "vercel" in bl or "railway" in bl:
            obj, txt = _format_walkthrough(
                f"Edge reverse-proxy / platform ({badge}) client traffic accept karke backend app tak forward karta hai.",
                "Missing HSTS, permissive path normalization, ya exposed version banners se unpatched routes aur fallback paths probe karke edge protections ko bypass kiya ja sakta hai.",
                "Old CVE fingerprinting, clickjacking, MIME-sniffing aur unprotected staging preview access.",
                "server_tokens off rakho, HSTS + CSP + X-Frame-Options lagao aur internal routes (.env/.git/.map) edge par 403 block karo.",
            )
            fix = build_stack_header_configs({"primary_edge": badge}, host)
        elif any(k in bl for k in ("fastapi", "express", "django", "laravel", "spring", "php", "asp.net")):
            obj, txt = _format_walkthrough(
                f"{badge} backend REST/GraphQL endpoints JSON requests handle karte hain.",
                "Agar kisi endpoint par JWT verify, algorithm pinning (HS256/RS256), ya database row owner check miss ho, toh altered user IDs ya forged header claims se authorization overpass ho sakti hai.",
                "IDOR ke zariye dusre users ka private data, profile ya payment order status unauthorized read/modify ho sakta hai.",
                "Har protected router par central Bearer JWT verification + database ownership guard (record.owner_id == user.sub) enforce karo.",
            )
            fix = build_stack_auth_fix({"primary_backend": badge}, host)
        elif any(k in bl for k in ("next", "react", "vue", "flutter web")):
            obj, txt = _format_walkthrough(
                f"{badge} client bundle browser mein execute hota hai aur saare public API URLs aur keys download hoti hain.",
                "Agar build pipeline mein source maps (.js.map) ya server secrets/staging API URLs bundle ho jayein, toh DevTools se unguarded admin/internal endpoints discover karke frontend controls overpass kiye ja sakte hain.",
                "Frontend UI hide hone ke bawajood hidden API routes aur leaked client keys ka misuse.",
                "Production mein .map files block karo, koi secret NEXT_PUBLIC_/VITE_ var mein mat rakho aur har action backend RBAC par verify karo.",
            )
            fix = "# Strip production source maps (*.map -> 404) and verify all privileges server-side."
        elif any(k in bl for k in ("firebase", "supabase")):
            obj, txt = _format_walkthrough(
                f"Client app mein {badge} project endpoint / public anon key embed hoti hai.",
                "Agar Firestore Security Rules ya Supabase Postgres RLS policies permissive (`true`) chhoot jayein, toh client key ke saath direct REST query bhejkar authentication overpass ki ja sakti hai.",
                "Pura user collection ya database tables bina login ya cross-tenant read ho sakte hain.",
                "Firestore mein `request.auth != null && request.auth.uid == userId` aur Supabase par har table par strict RLS policies ON karo.",
            )
            fix = "// Firebase: allow read, write: if request.auth != null && request.auth.uid == userId;\n-- Supabase: ALTER TABLE records ENABLE ROW LEVEL SECURITY;"
        else:
            obj, txt = _format_walkthrough(
                f"{badge} component '{target_name}' ke runtime / transport stack ka hissa hai.",
                "Agar default debug flags, weak permissions, ya unprotected external SDK/endpoints khule rahein, toh standard client checks ko reverse-engineering ya proxy se overpass kiya ja sakta hai.",
                "Sensitive session metadata, internal API endpoints ya analytics leakage ka khatra.",
                f"{badge} ke release hardening defaults (TLS pinning, minimal permissions, stripped debug symbols) enforce karo.",
            )
            fix = "# Audit component defaults, disable debug flags, and enforce TLS pinning / server-side validation."
        obj["badge"] = badge
        obj["summary_text"] = txt
        obj["fix_code"] = fix
        items.append(obj)
    return items


def build_finding_attack_walkthrough(
    finding: dict,
    target_name: str,
    stack_badges: list[str] | None = None,
) -> tuple[dict, str]:
    """Attach conceptual Step 1 -> Step 2 (Bypass/Overpass) -> Step 3 -> Step 4 Hinglish walkthrough to a finding."""
    cat_l = str(finding.get("category", "")).lower()
    title_l = str(finding.get("title_en", "")).lower()
    loc = str(finding.get("exact_location") or target_name)
    hay = f"{cat_l} {title_l}"

    if "cors" in hay:
        return _format_walkthrough(
            f"Browser/API endpoint '{loc}' Cross-Origin response headers bhejta hai.",
            "Origin header reflect hone ya wildcard `*` ke saath credentials khule rehne par third-party webpage user ke signed-in session se API responses padh sakti hai, is tarah same-origin boundary overpass ho jati hai.",
            "Victim jab kisi untrusted site par jata hai toh uske private profile, tokens ya account balance data expose ho sakta hai.",
            "CORS allowlist mein sirf apna exact `https://` origin whitelist karo aur arbitrary Origin reflection band karo.",
        )
    if "cookie" in hay:
        return _format_walkthrough(
            f"Authentication cookie response header '{loc}' se set ho rahi hai.",
            "Agar `HttpOnly` missing hai toh XSS script `document.cookie` read kar sakti hai, aur `SameSite` missing hone par cross-site form requests ke saath session cookie automatically attach hokar auth boundary overpass kar sakti hai.",
            "Session hijacking aur unauthorized account actions (password/email/order change).",
            "`Set-Cookie` par `__Host-` prefix, `HttpOnly`, `Secure` aur `SameSite=Strict` flags lagao.",
        )
    if "graphql" in hay:
        return _format_walkthrough(
            f"GraphQL API endpoint '{loc}' public queries accept karta hai.",
            "Introspection enabled hone par `__schema` query se saare hidden mutations, admin fields aur nested relations map karke frontend UI hidden controls ko overpass kiya ja sakta hai.",
            "Internal admin/private object queries discover hokar authorization gaps exploit ho sakte hain.",
            "Production GraphQL server par introspection disable karo aur query depth + field-level RBAC enforce karo.",
        )
    if "jwt" in hay or "alg=none" in hay:
        return _format_walkthrough(
            f"API authentication layer '{loc}' Bearer JWT tokens accept karti hai.",
            "Agar server `alg='none'` reject na kare, missing `exp` check na ho, ya token ke `role`/`is_admin` claims bina DB cross-check ke maan liye jayein, toh altered claims ke saath privilege wall overpass ho sakti hai.",
            "Normal user ya guest token ke zariye Admin/Privilege escalation ho sakta hai.",
            "`jwt.decode(..., algorithms=['HS256'], options={'require': ['exp', 'sub']})` lagao aur role DB se verify karo.",
        )
    if "idor" in hay or "ownership" in hay or "without session auth" in hay:
        return _format_walkthrough(
            f"Resource endpoint '{loc}' object identifier (ID/UUID) ke basis par data return karta hai.",
            "Server token verify karne ke baad yeh check nahi karta ki `record.owner_id == current_user.sub`, isliye ID change karke dusre user ke objects tak pahunch kar access-control overpass ho jata hai.",
            "Customer PII, orders, invoices aur wallet records cross-account leak ho sakte hain.",
            "Har endpoint handler mein `WHERE id = :id AND owner_id = :current_user_id` ownership verification lagao.",
        )
    if any(k in hay for k in ("secret", "key", ".env", ".git", "password", "razorpay", "stripe", "aws", "database", "github")):
        return _format_walkthrough(
            f"Source code, bundle ya public config file '{loc}' par credential indicator mila hai.",
            "Public `.env`, `.git` ya frontend JS/APK chunks mein embed key seedhe padhkar backend/cloud APIs ko direct call kiya ja sakta hai — isse app login aur rate-limit layer completely overpass ho jati hai.",
            "Direct cloud bill drain, DB access, ya payment webhook/account takeover.",
            "Exposed credential ko abhi provider console par revoke/rotate karo aur `.gitignore` + `gitleaks` pre-commit hook lagao.",
        )
    if any(k in hay for k in ("firebase", "firestore", "supabase", "s3", "bucket")):
        return _format_walkthrough(
            f"Cloud database / storage endpoint '{loc}' public internet se reachable hai.",
            "Agar client config mein project URL milne ke baad Security Rules / RLS (`auth.uid == owner`) off ho, toh API calls seedhe backend server ko overpass karke storage/DB table read kar leti hain.",
            "Complete database dump ya user uploaded files unauthorized download ho sakti hain.",
            "Firestore/RTDB Security Rules, Supabase RLS aur S3 Block Public Access abhi enforce karo.",
        )
    if any(k in hay for k in ("header", "hsts", "csp", "x-frame", "x-content", "banner", "http", "tls", "ssl")):
        stack_note = f" ({', '.join((stack_badges or [])[:2])})" if stack_badges else ""
        return _format_walkthrough(
            f"Edge / web server response '{loc}'{stack_note} par transport ya browser security header missing hai.",
            "Missing HSTS, CSP ya X-Frame-Options se browser protections weak rehti hain; unencrypted HTTP downgrade ya iframe clickjacking ke zariye security layer overpass ho sakti hai.",
            "Network MITM downgrade, UI redress clickjacking ya inline XSS execution ka khatra.",
            "Nginx, Apache ya Cloudflare Transform Rules mein HSTS, CSP, X-Frame-Options aur `server_tokens off` lagao.",
        )
    if any(k in hay for k in ("webview", "pinning", "trustallcerts", "cleartext", "debuggable", "backup", "apk", "native", "dex", "sqlite", "tracker", "ad /")):
        return _format_walkthrough(
            f"Android binary / APK component '{loc}' client device par inspect kiya ja sakta hai.",
            "Agar SSL pinning missing ho, `TrustAllCerts` enable ho, `WebView` JS bridge open ho, ya `debuggable=true` ho, toh MITM proxy aur static decompilation ke zariye app ki API/TLS security overpass ho jati hai.",
            "Hardcoded endpoints/keys leak, session token sniffing aur local data extraction.",
            "Custom `network_security_config.xml` + OkHttp CertificatePinner lagao, `debuggable=false` rakho aur ProGuard/R8 ON karo.",
        )
    if "cert-in" in hay:
        return _format_walkthrough(
            f"Target '{target_name}' mein Critical/High ya secret findings detect hui hain.",
            "Incident hone ke baad agar logs/credentials turant contain na kiye jayein toh attacker persistent tokens ke zariye patches ko bhi overpass kar sakta hai.",
            "CERT-In (28.04.2022) aur DPDP Act compliance violation + extended breach exposure.",
            "T+0h key rotation, >=180 days immutable log backup aur 6 hours mein `incident@cert-in.org.in` readiness follow karo.",
        )
    return _format_walkthrough(
        f"'{loc}' par misconfiguration ya exposed surface detect hua hai.",
        "Default/permissive settings ki wajah se unauthenticated ya malformed requests security boundary ko overpass kar sakti hain.",
        "Unauthorized metadata leakage ya service reliability impact.",
        "Neeche diya gaya exact fix patch apply karke KavachScan Re-Scan se verify karein.",
    )


def enrich_findings_and_report(
    target_name: str,
    findings: list[dict],
    stack_info: dict | None = None,
    is_apk: bool = False,
) -> tuple[list[dict], dict]:
    """Attach fix_code parity, attack_walkthrough, Secret-Shield (.gitignore + gitleaks), and CERT-In 6-Hour Playbook."""
    s_info = stack_info or {"badges": []}
    badges = list(s_info.get("badges") or [])
    gitleaks_snippet = build_secret_shield_snippet()

    secret_present = False
    for f in findings:
        fix = str(f.get("fix_code") or f.get("remediation_code") or "# Apply security hardening patch").strip()
        hay = f"{f.get('category', '')} {f.get('title_en', '')}".lower()
        if any(k in hay for k in ("secret", "key", "github", ".env", "password", "token", "razorpay", "stripe", "aws")):
            secret_present = True
            if "gitleaks" not in fix:
                fix = f"{fix}\n\n{gitleaks_snippet}"
        f["remediation_code"] = fix
        f["fix_code"] = fix

    playbook = generate_certin_playbook(target_name, badges, findings)
    has_crit_or_high = any(f.get("severity") in ("Critical", "High") for f in findings)
    already_has_playbook = any(f.get("category") == "CERT-In 6-Hour Incident Playbook" for f in findings)

    if (has_crit_or_high or secret_present) and not already_has_playbook:
        findings.append({
            "severity": "Info",
            "category": "CERT-In 6-Hour Incident Playbook",
            "title_en": f"CERT-In 6-Hour Incident Response Playbook Ready ({playbook['critical_high_count']} Priority Risks)",
            "title_hi": "CERT-In 6-Ghante Incident Response Playbook taiyar hai (Copy & Follow Karein)",
            "exact_location": f"{target_name} [CERT-In / DPDP Compliance]",
            "masked_preview": f"Target Stack: {playbook['stack_summary'][:70]}",
            "attack_risk_en": "Under CERT-In Directions (28.04.2022), security incidents in India require log preservation (180 days) and notification within 6 hours.",
            "attack_risk_hi": "India mein CERT-In niyamon ke mutabik incident milne par 6 ghante ke andar response aur 180 din logs preserve rakhna zaroori hai.",
            "voice_narration_hi": "Bhai aapke target ke liye customized CERT-In 6-Hour Incident Response Playbook generate ho gaya hai. Get Fix Code dabakar poori checklist copy karein.",
            "remediation_code": playbook["playbook_text"],
            "fix_code": playbook["playbook_text"],
        })

    for f in findings:
        if not f.get("attack_walkthrough"):
            wt_obj, wt_txt = build_finding_attack_walkthrough(f, target_name, badges)
            f["attack_walkthrough"] = wt_obj
            f["attack_walkthrough_text"] = wt_txt

    return findings, playbook
