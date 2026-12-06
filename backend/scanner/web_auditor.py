import re
from urllib.parse import urljoin
import httpx
from scanner.secrets_engine import scan_text_for_secrets

SENSITIVE_PATHS = [
    ("/.env", "Critical", "Exposed .env Environment File", "पब्लिक .env फ़ाइल खुली मिली"),
    ("/.git/config", "Critical", "Exposed Git Repository Config", "Git रिपॉज़िटरी कॉन्फ़िग फ़ाइल खुली मिली"),
    ("/swagger.json", "Medium", "Public Swagger API Docs Exposed", "Swagger API डॉक्यूमेंटेशन पब्लिक है"),
    ("/phpinfo.php", "High", "Exposed phpinfo() Diagnostics", "सर्वर की phpinfo फ़ाइल पब्लिक है"),
    ("/wp-config.php.bak", "Critical", "WordPress Config Backup Exposed", "WordPress कॉन्फ़िग बैकअप फ़ाइल खुली है"),
    ("/backup.zip", "Critical", "Public Website Backup Archive", "वेबसाइट का backup.zip पब्लिक है"),
]

REQUIRED_HEADERS = {
    "strict-transport-security": ("HSTS Header Missing", "HSTS सिक्योरिटी हेडर गायब है"),
    "content-security-policy": ("Content-Security-Policy (CSP) Missing", "CSP (XSS सुरक्षा) हेडर गायब है"),
    "x-frame-options": ("X-Frame-Options Missing (Clickjacking Risk)", "X-Frame-Options हेडर गायब है"),
    "x-content-type-options": ("X-Content-Type-Options Missing", "X-Content-Type-Options हेडर गायब है"),
}

async def audit_website(target_url: str) -> list[dict]:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    findings = []
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True, verify=False) as client:
        try:
            resp = await client.get(target_url)
        except Exception as e:
            return [{
                "severity": "High",
                "category": "Connection / TLS Error",
                "title_en": "Target Unreachable or TLS Handshake Failed",
                "title_hi": "वेबसाइट कनेक्ट नहीं हो पाई या SSL एरर आया",
                "exact_location": target_url,
                "masked_preview": str(e)[:120],
                "attack_risk_en": "Broken SSL/TLS allows man-in-the-middle interception.",
                "attack_risk_hi": "गलत SSL सर्टिफिकेट से यूज़र का डेटा बीच में चोरी हो सकता है।",
                "voice_narration_en": f"Could not reach {target_url} securely. Check SSL certificate.",
                "voice_narration_hi": f"वेबसाइट {target_url} से सुरक्षित कनेक्शन नहीं बन पाया। अपना एस-एस-एल सर्टिफिकेट जांचें।",
                "remediation_code": "# Install a valid Let's Encrypt TLS certificate."
            }]

        # 1. HTTPS Check
        if str(resp.url).startswith("http://"):
            findings.append({
                "severity": "High",
                "category": "Insecure Protocol",
                "title_en": "Website Running Over Unencrypted HTTP",
                "title_hi": "वेबसाइट बिना SSL (HTTP) पर चल रही है",
                "exact_location": str(resp.url),
                "masked_preview": "http://",
                "attack_risk_en": "Login passwords submitted on HTTP pages are visible in plain text.",
                "attack_risk_hi": "HTTP पेज पर डाले गए पासवर्ड नेटवर्क पर साफ़ दिखाई देते हैं।",
                "voice_narration_en": "High risk! Your website uses HTTP instead of HTTPS. Passwords can be intercepted.",
                "voice_narration_hi": "सावधान! आपकी वेबसाइट बिना एस-एस-एल यानी एच-टी-टी-पी पर चल रही है, जहाँ से कोई भी पासवर्ड पढ़ सकता है।",
                "remediation_code": "return 301 https://$host$request_uri;"
            })

        # 2. Missing Security Headers & Wildcard CORS
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        if headers_lower.get("access-control-allow-origin") == "*":
            findings.append({
                "severity": "Medium",
                "category": "CORS Misconfiguration",
                "title_en": "Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
                "title_hi": "असुरक्षित CORS पॉलिसी (*) चालू है",
                "exact_location": f"{resp.url} [Response Header]",
                "masked_preview": "Access-Control-Allow-Origin: *",
                "attack_risk_en": "Any external malicious site can send cross-origin requests to your API.",
                "attack_risk_hi": "कोई भी बाहरी वेबसाइट आपके API से डेटा मांग सकती है।",
                "voice_narration_en": "CORS wildcard detected. Restrict allowed origins to your own domain.",
                "voice_narration_hi": "आपकी वेबसाइट पर ओपन CORS पॉलिसी लगी है, इसे केवल अपने डोमेन तक सीमित करें।",
                "remediation_code": "Access-Control-Allow-Origin: https://yourdomain.com"
            })

        for h_key, (t_en, t_hi) in REQUIRED_HEADERS.items():
            if h_key not in headers_lower:
                findings.append({
                    "severity": "Low",
                    "category": "Missing Security Header",
                    "title_en": t_en,
                    "title_hi": t_hi,
                    "exact_location": f"{resp.url} [HTTP Headers]",
                    "masked_preview": f"Missing: {h_key}",
                    "attack_risk_en": f"Missing {h_key} increases exposure to XSS, clickjacking, or MIME sniffing.",
                    "attack_risk_hi": f"{h_key} हेडर न होने से वेबसाइट पर क्लिकजैकिंग या XSS का खतरा बढ़ता है।",
                    "voice_narration_en": f"{t_en} on {resp.url}. Add this header in your web server config.",
                    "voice_narration_hi": f"आपकी वेबसाइट पर {t_hi}। इसे सर्वर सेटिंग में जोड़ें।",
                    "remediation_code": f"add_header {h_key} \"always\";"
                })

        # 3. Scan Homepage HTML + Linked Public JS Bundles for Leaked API Keys/Passwords
        html = resp.text[:500_000]
        findings.extend(scan_text_for_secrets(html, str(resp.url)))

        js_links = re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', html, re.I)[:5]
        for js_src in js_links:
            full_js = urljoin(str(resp.url), js_src)
            try:
                js_resp = await client.get(full_js)
                if js_resp.status_code == 200:
                    findings.extend(scan_text_for_secrets(js_resp.text[:400_000], full_js))
            except Exception:
                continue

        # 4. Probe Accidental Public Sensitive Files
        for path, sev, t_en, t_hi in SENSITIVE_PATHS:
            probe_url = urljoin(str(resp.url), path)
            try:
                p_resp = await client.get(probe_url)
                if p_resp.status_code == 200 and len(p_resp.text) > 10 and "<html" not in p_resp.text[:200].lower():
                    findings.append({
                        "severity": sev,
                        "category": "Exposed Sensitive File",
                        "title_en": t_en,
                        "title_hi": t_hi,
                        "exact_location": probe_url,
                        "masked_preview": p_resp.text[:80].replace("\n", " "),
                        "attack_risk_en": f"Publicly accessible {path} directly leaks server credentials or source code.",
                        "attack_risk_hi": f"आपकी वेबसाइट पर {path} फ़ाइल पब्लिक रूप से खुली है, जहाँ से कोई भी जाकर पासवर्ड या सीक्रेट की देख सकता है।",
                        "voice_narration_en": f"Critical alert! {t_en} at {probe_url}. Block public access immediately.",
                        "voice_narration_hi": f"गंभीर अलर्ट! आपकी वेबसाइट पर {t_hi} — लोकेशन है {probe_url}। यहाँ से कोई भी आपका पासवर्ड निकाल सकता है, इसे तुरंत ब्लॉक करें।",
                        "remediation_code": "location ~ /\\.(env|git) { deny all; return 404; }"
                    })
            except Exception:
                continue

    return findings
