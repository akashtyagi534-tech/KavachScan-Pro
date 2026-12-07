import re
from urllib.parse import urljoin, urlparse
import httpx

from scanner.secrets_engine import mask_secret, scan_text_for_secrets
from scanner.web_auditor import is_public_target, normalize_url


HACKER_EYE_PATHS = [
    ("/.env", "Critical", "Environment Secrets File (.env)", "ENV Config & API Secrets"),
    ("/.git/config", "Critical", "Git Metadata Config (/.git/config)", "Source Code History Exposure"),
    ("/backup.zip", "Critical", "Compressed Site Archive (/backup.zip)", "Full Site Backup Downloadable"),
    ("/db.sql", "Critical", "SQL Database Dump (/db.sql)", "Database Schema/Rows Exposed"),
    ("/phpinfo.php", "High", "PHP Server Diagnostics (/phpinfo.php)", "Server Env & Extensions Exposed"),
    ("/swagger.json", "Medium", "OpenAPI Swagger Spec (/swagger.json)", "Full API Route Schema Public"),
    ("/api-docs", "Medium", "API Docs Interface (/api-docs)", "Internal Endpoint Directory Public"),
    ("/graphql", "Medium", "GraphQL Endpoint (/graphql)", "Check Introspection & Auth"),
    ("/admin", "High", "Admin Panel Route (/admin)", "Public Admin Route Reachable"),
    ("/dashboard", "High", "Dashboard Route (/dashboard)", "Verify Auth Lock on Dashboard"),
    ("/firebase.json", "Medium", "Firebase Hosting Config (/firebase.json)", "Hosting Rewrites & Rules Exposed"),
]

EXTRA_CLOUD_PATTERNS = [
    ("Supabase Project URL", r"https://[a-z0-9]{12,}\.supabase\.co", "High"),
    ("Supabase Service/Anon JWT Key", r"(?i)(?:supabase[_-]?(?:service|anon)?[_-]?key)\s*[:=]\s*['\"]([A-Za-z0-9._-]{24,})['\"]", "Critical"),
    ("AWS S3 Bucket Endpoint", r"https?://[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com", "Medium"),
    ("Internal Staging/Admin URL", r"https?://(?:staging|dev|internal|admin)[a-zA-Z0-9.-]+\.[a-z]{2,}(?:/[^\s\"'<>]*)?", "Medium"),
    ("Firebase Config Object", r"apiKey\s*:\s*['\"]AIza[0-9A-Za-z\-_]{35}['\"]", "High"),
]


async def _safe_head_or_snippet(client: httpx.AsyncClient, url: str) -> tuple[int, str, dict]:
    """Read-only status, headers, and small text prefix without downloading large archives."""
    try:
        async with client.stream("GET", url) as resp:
            chunks = []
            total = 0
            async for chunk in resp.aiter_bytes():
                chunks.append(chunk)
                total += len(chunk)
                if total >= 16384:
                    break
            raw = b"".join(chunks).decode("utf-8", errors="ignore")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status_code, raw, hdrs
    except Exception:
        return 0, "", {}


def _is_meaningful_open_door(path: str, status: int, snippet: str, content_type: str) -> bool:
    if status != 200:
        return False
    low = snippet.lower()
    if "<html" in low and ("<!doctype" in low or "<title>" in low):
        if path in ("/admin", "/dashboard", "/api-docs", "/graphql"):
            return "login" not in low and "sign in" not in low and "password" not in low
        return False
    if path == "/.env" and "=" in snippet:
        return True
    if path == "/.git/config" and "[core]" in low:
        return True
    if path == "/phpinfo.php" and "php version" in low:
        return True
    if path == "/firebase.json" and ("hosting" in low or "rewrites" in low or "rules" in low):
        return True
    if path == "/swagger.json" and ("openapi" in low or "swagger" in low or "paths" in low):
        return True
    if path in ("/backup.zip", "/db.sql"):
        is_zip = snippet.startswith("PK") or "zip" in content_type.lower()
        is_sql = any(tok in low for tok in ("create table", "insert into", "-- mysql", "pg_dump"))
        return is_zip or is_sql
    return len(snippet.strip()) > 12


async def crawl_deep_hacker_xray(
    target_url: str,
    auth_headers: dict[str, str] | None = None,
) -> dict:
    """Deep non-destructive Hacker-Eye crawl across HTML, JS bundles, source maps, and forgotten paths."""
    norm = normalize_url(target_url)
    ok, resolved_ip, err = is_public_target(norm)
    if not ok:
        raise ValueError(err or "Target host is blocked")

    headers = {"User-Agent": "KavachScan-Pro-HackerEye/3.3 (Authorized Security Audit)"}
    if auth_headers:
        for k, v in auth_headers.items():
            if k and v:
                headers[k] = v

    parsed_base = urlparse(norm)
    findings: list[dict] = []
    open_doors: list[dict] = []
    forgotten_keys: list[dict] = []
    attack_paths: list[dict] = []
    crawled_bundles: list[str] = []
    robots_hidden_paths: list[str] = []

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(12.0, connect=6.0),
        follow_redirects=True,
        headers=headers,
    ) as client:
        # 1. Fetch Main HTML & Extract JS Bundles
        main_status, main_html, main_hdrs = await _safe_head_or_snippet(client, norm)
        if not main_status:
            # Fallback full bounded GET if stream returned empty HTML
            try:
                r_main = await client.get(norm)
                main_status = r_main.status_code
                main_html = r_main.text[:450000]
                main_hdrs = {k.lower(): v for k, v in r_main.headers.items()}
            except Exception:
                pass
        else:
            try:
                r_full = await client.get(norm)
                main_html = r_full.text[:450000]
                main_hdrs = {k.lower(): v for k, v in r_full.headers.items()}
            except Exception:
                pass

        # Scan Main HTML secrets
        if main_html:
            html_secrets = scan_text_for_secrets(main_html, f"{parsed_base.netloc}/index.html")
            findings.extend(html_secrets)
            for s in html_secrets:
                forgotten_keys.append({
                    "category": s["title_en"],
                    "severity": s["severity"],
                    "file_location": s["exact_location"],
                    "snippet_masked": s.get("masked_preview", "****"),
                    "publicly_readable": True,
                    "fix_patch": s["remediation_code"],
                })

        # Discover script bundles (bounded to 8 same-origin/CDN JS assets)
        js_urls: list[str] = []
        if main_html:
            for src in re.findall(r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', main_html, flags=re.I):
                full_js = urljoin(norm, src)
                if full_js not in js_urls:
                    js_urls.append(full_js)
                if len(js_urls) >= 8:
                    break

        # 2. Fetch robots.txt & sitemap.xml (disallowed / hidden route discovery)
        for meta_path in ("/robots.txt", "/sitemap.xml"):
            st, txt, _ = await _safe_head_or_snippet(client, urljoin(norm, meta_path))
            if st == 200 and txt:
                if meta_path == "/robots.txt":
                    for ln in txt.splitlines():
                        if ln.lower().startswith("disallow:"):
                            p = ln.split(":", 1)[1].strip()
                            if p and p not in ("/", "") and p not in robots_hidden_paths:
                                robots_hidden_paths.append(p[:80])
                else:
                    for loc_m in re.findall(r"<loc>(https?://[^<]+)</loc>", txt)[:15]:
                        p = urlparse(loc_m).path
                        if any(k in p.lower() for k in ("admin", "api", "internal", "stage", "dev", "debug")):
                            if p not in robots_hidden_paths:
                                robots_hidden_paths.append(p[:80])

        # 3. Crawl JS bundles + probe .js.map Source Maps
        for js_url in js_urls:
            js_ok, _, _ = is_public_target(js_url)
            if not js_ok:
                continue
            try:
                rj = await client.get(js_url)
                if rj.status_code != 200:
                    continue
                bundle_name = urlparse(js_url).path.split("/")[-1] or js_url
                crawled_bundles.append(bundle_name)
                body = rj.text[:450000]

                # Secrets Engine scan
                for s in scan_text_for_secrets(body, bundle_name):
                    findings.append(s)
                    forgotten_keys.append({
                        "category": s["title_en"],
                        "severity": s["severity"],
                        "file_location": s["exact_location"],
                        "snippet_masked": s.get("masked_preview", "****"),
                        "publicly_readable": True,
                        "fix_patch": s["remediation_code"],
                    })

                # Extra Cloud / Supabase / S3 / Staging patterns
                for idx, line in enumerate(body.splitlines(), start=1):
                    if len(line) > 5000:
                        continue
                    for cat_label, pat, sev in EXTRA_CLOUD_PATTERNS:
                        for m in re.finditer(pat, line):
                            val = m.group(1) if m.groups() else m.group(0)
                            masked = mask_secret(val) if sev == "Critical" else val[:90]
                            key_entry = {
                                "category": cat_label,
                                "severity": sev,
                                "file_location": f"{bundle_name} (Line {idx})",
                                "snippet_masked": masked,
                                "publicly_readable": True,
                                "fix_patch": "# Move keys/staging URLs out of client bundles & restrict bucket/DB RLS policies.",
                            }
                            if not any(fk["file_location"] == key_entry["file_location"] and fk["category"] == cat_label for fk in forgotten_keys):
                                forgotten_keys.append(key_entry)
                                findings.append({
                                    "severity": sev,
                                    "category": "Cloud / JS Bundle Exposure",
                                    "title_en": f"{cat_label} in JS Bundle",
                                    "title_hi": f"{bundle_name} mein {cat_label} khula mila",
                                    "exact_location": f"{bundle_name} (Line {idx})",
                                    "attack_risk_en": f"Public bundle {bundle_name} line {idx} reveals {cat_label}: {masked}",
                                    "attack_risk_hi": f"Developer ne {bundle_name} ki line {idx} par {cat_label} ({masked}) public JS mein chhod diya hai.",
                                    "remediation_code": key_entry["fix_patch"],
                                })

                # Source map probe (.js.map)
                map_url = js_url.split("?")[0] + ".map"
                st_m, map_txt, _ = await _safe_head_or_snippet(client, map_url)
                if st_m == 200 and '"mappings"' in map_txt:
                    findings.append({
                        "severity": "High",
                        "category": "Source Map Exposure",
                        "title_en": f"Exposed JS Source Map ({bundle_name}.map)",
                        "title_hi": f"Source Code Map khula hai ({bundle_name}.map)",
                        "exact_location": map_url,
                        "attack_risk_en": "Exposed .js.map allows reading unminified frontend source architecture and hidden routes.",
                        "attack_risk_hi": "Exposed .js.map file se poora readable frontend source code aur hidden routes dikh sakte hain.",
                        "remediation_code": "# Block *.map in Nginx/CDN:\nlocation ~* \\.map$ { return 404; }",
                    })
                    open_doors.append({
                        "path": urlparse(map_url).path,
                        "url": map_url,
                        "status": 200,
                        "severity": "High",
                        "title": f"Source Map Public ({bundle_name}.map)",
                        "publicly_readable": True,
                    })
            except Exception:
                continue

        # 4. Forgotten Paths & Open Doors Probe (strictly bounded read-only status/snippet)
        for path, sev, title_en, desc_en in HACKER_EYE_PATHS:
            full = urljoin(norm, path)
            st, snip, hdrs = await _safe_head_or_snippet(client, full)
            is_open = _is_meaningful_open_door(path, st, snip, hdrs.get("content-type", ""))
            if is_open:
                open_doors.append({
                    "path": path,
                    "url": full,
                    "status": st,
                    "severity": sev,
                    "title": title_en,
                    "detail": desc_en,
                    "publicly_readable": True,
                })
                findings.append({
                    "severity": sev,
                    "category": "Exposed Sensitive Path",
                    "title_en": f"{title_en} (HTTP {st})",
                    "title_hi": f"Khula Rasta: {path} bina lock (HTTP {st}) khula mila",
                    "exact_location": full,
                    "attack_risk_en": f"{desc_en} returned HTTP {st} without authentication.",
                    "attack_risk_hi": f"Bina login ke {path} par HTTP {st} response aa raha hai — {desc_en}.",
                    "remediation_code": f"# Block public access on {path}:\nlocation = {path} {{ deny all; return 403; }}",
                })

        # 5. Firebase RTDB Public Read-Only Probe if firebaseio.com URL discovered
        for fk in list(forgotten_keys):
            if "firebase" in fk["category"].lower() and ".firebaseio.com" in fk["snippet_masked"]:
                fb_match = re.search(r"https://[a-z0-9-]+\.firebaseio\.com", fk["snippet_masked"])
                if fb_match:
                    fb_url = fb_match.group(0)
                    st_fb, fb_body, _ = await _safe_head_or_snippet(client, f"{fb_url}/.json?shallow=true")
                    if st_fb == 200 and "permission_denied" not in fb_body.lower():
                        fk["publicly_readable"] = True
                        open_doors.append({
                            "path": "/.json?shallow=true",
                            "url": fb_url,
                            "status": 200,
                            "severity": "Critical",
                            "title": "Publicly Readable Firebase RTDB",
                            "detail": "Firebase database rules allow unauthenticated .read access",
                            "publicly_readable": True,
                        })

    # 6. Build Interactive Hinglish Step-by-Step Attack Path Cards (Safe Read-Only PoC Proof)
    for idx, f in enumerate(findings[:12], start=1):
        loc = f.get("exact_location", norm)
        sev = f.get("severity", "Medium")
        title_hi = f.get("title_hi") or f.get("title_en") or "Security Misconfiguration"
        attack_paths.append({
            "step_id": idx,
            "severity": sev,
            "title_hi": title_hi,
            "title_en": f.get("title_en", ""),
            "exact_mistake_hi": f"Developer ne {loc} par security lock / environment isolation miss kar diya hai.",
            "file_location": loc,
            "read_only_poc_request": f"GET {loc if loc.startswith('http') else norm} (Read-Only Status & Header Check)",
            "live_proof_status": "Verified Exposed (Read-Only Check)" if any(d["url"] in str(loc) for d in open_doors) else "Confirmed in Scanned Artifact/Response",
            "walkthrough_steps_hi": [
                f"1. Exact Jagah: {loc}",
                f"2. Kyun Khula Hai: {f.get('attack_risk_hi') or f.get('attack_risk_en')}",
                "3. Safe Verification: Read-only status/content signature check se issue confirm hua.",
            ],
            "fix_patch": f.get("remediation_code") or "# Apply server JWT middleware + remove public exposure.",
        })

    # Scoring aligned with calculate_score weights
    penalty = sum({"Critical": 25, "High": 15, "Medium": 8, "Low": 3}.get(f.get("severity", "Low"), 3) for f in findings)
    score = max(0, min(100, 100 - penalty))

    door_names = ", ".join(d["path"] for d in open_doors[:3]) if open_doors else "koi sensitive admin/backup file open nahi"
    key_count = len(forgotten_keys)
    voice_hi = (
        f"Bhai, {parsed_base.netloc} ka Hacker-Eye Deep X-Ray complete ho gaya hai. Security score {score}/100 aaya hai. "
        f"Open doors check mein {len(open_doors)} khule raste ({door_names}) aur JS/HTML bundles mein {key_count} chhoti/chhupi keys ya cloud configs mile hain. "
        + (f"Sabse pehla bada risk hai {findings[0].get('title_hi') or findings[0].get('title_en')}. Attack-Path simulator mein step-by-step fix patch dekh sakte ho!" if findings else "Koi khula route ya hardcoded key nahi mili, site ka surface strong hai!")
    )

    return {
        "ok": True,
        "target_name": norm,
        "resolved_ip": resolved_ip,
        "security_score": score,
        "findings": findings,
        "open_doors": open_doors,
        "forgotten_keys": forgotten_keys,
        "attack_paths": attack_paths,
        "crawled_bundles": crawled_bundles,
        "robots_hidden_paths": robots_hidden_paths,
        "voice_narration_hi": voice_hi,
    }


async def verify_developer_patch_live(target_url: str) -> dict:
    """Strictly read-only live re-verification for Developer Verify Links (/verify/{token})."""
    norm = normalize_url(target_url)
    ok, ip, err = is_public_target(norm)
    if not ok:
        return {"ok": False, "verified": False, "verdict": err or "Invalid host", "checks": []}

    checks: list[dict] = []
    failed = 0
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(10.0, connect=5.0),
        follow_redirects=True,
        headers={"User-Agent": "KavachScan-LivePatchVerifier/3.3"},
    ) as client:
        st, _, hdrs = await _safe_head_or_snippet(client, norm)
        checks.append({
            "name": "Target Reachability & HTTPS",
            "passed": norm.startswith("https://") and st in (200, 301, 302, 401, 403),
            "detail": f"HTTPS={'Yes' if norm.startswith('https://') else 'No'} (HTTP {st})",
        })
        for h_key, label in (
            ("strict-transport-security", "HSTS Header Enabled"),
            ("content-security-policy", "Content-Security-Policy (CSP)"),
            ("x-frame-options", "X-Frame-Options Clickjacking Lock"),
            ("x-content-type-options", "X-Content-Type-Options: nosniff"),
        ):
            present = h_key in hdrs
            if not present:
                failed += 1
            checks.append({
                "name": label,
                "passed": present,
                "detail": hdrs.get(h_key, "Missing")[:80] if present else "Header Missing",
            })

        for sens in ("/.env", "/.git/config", "/phpinfo.php"):
            sst, sbody, _ = await _safe_head_or_snippet(client, urljoin(norm, sens))
            exposed = _is_meaningful_open_door(sens, sst, sbody, "")
            if exposed:
                failed += 1
            checks.append({
                "name": f"Sensitive Route Locked ({sens})",
                "passed": not exposed,
                "detail": "EXPOSED (HTTP 200)" if exposed else f"Locked / Not Public (HTTP {sst or 'N/A'})",
            })

    verified = failed == 0
    return {
        "ok": True,
        "verified": verified,
        "target_url": norm,
        "resolved_ip": ip,
        "verdict": "PATCH VERIFIED & LOCKED ✅" if verified else f"{failed} Security Hardening Check(s) Still Pending ⚠️",
        "checks": checks,
    }
