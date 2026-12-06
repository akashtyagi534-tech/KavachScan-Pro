import re

SECRET_PATTERNS = [
    ("Google / Gemini / Maps API Key", r"AIza[0-9A-Za-z\-_]{35}", "Critical"),
    ("Firebase Realtime DB URL", r"https://[a-z0-9-]+\.firebaseio\.com", "High"),
    ("AWS Access Key ID", r"AKIA[0-9A-Z]{16}", "Critical"),
    ("Razorpay Live Key", r"rzp_live_[0-9a-zA-Z]{14,}", "Critical"),
    ("Stripe Live Secret Key", r"sk_live_[0-9a-zA-Z]{24,}", "Critical"),
    ("Telegram Bot Token", r"\b[0-9]{8,10}:[0-9A-Za-z_-]{35}\b", "Critical"),
    ("GitHub Personal Access Token", r"ghp_[0-9a-zA-Z]{36}", "Critical"),
    ("Private RSA / SSH Key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Critical"),
    ("Database Connection String", r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?):\/\/[^\s\"'<>]{10,}", "Critical"),
    ("Hardcoded Password / Secret", r"(?i)(?:password|passwd|db_pass|api_secret|jwt_secret|admin_pass)\s*[:=]\s*['\"]([^'\"]{4,64})['\"]", "Critical"),
    ("Exposed JWT Token", r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "High"),
]

def mask_secret(val: str) -> str:
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}...{val[-4:]}"

def scan_text_for_secrets(text: str, source_name: str) -> list[dict]:
    findings = []
    seen = set()
    lines = text.splitlines()

    for line_no, line in enumerate(lines, start=1):
        for secret_type, pattern, severity in SECRET_PATTERNS:
            for match in re.finditer(pattern, line):
                raw = match.group(0)
                key = (secret_type, raw, line_no)
                if key in seen:
                    continue
                seen.add(key)
                masked = mask_secret(raw)
                findings.append({
                    "severity": severity,
                    "category": "Exposed Secret / Password",
                    "title_en": f"{secret_type} Exposed",
                    "title_hi": f"{secret_type} खुले में मिली",
                    "exact_location": f"{source_name} (Line {line_no})",
                    "masked_preview": masked,
                    "attack_risk_en": f"Anyone inspecting {source_name} at line {line_no} can extract this {secret_type} ({masked}) and gain unauthorized access to your backend, wallet, or database.",
                    "attack_risk_hi": f"कोई भी व्यक्ति {source_name} की लाइन नंबर {line_no} से आपकी यह {secret_type} ({masked}) निकालकर आपके अकाउंट, डेटाबेस या API का गलत इस्तेमाल कर सकता है।",
                    "voice_narration_en": f"Critical warning! A {secret_type} was found exposed in {source_name} at line {line_no}. Move it to server environment variables immediately.",
                    "voice_narration_hi": f"गंभीर चेतावनी! {source_name} की लाइन नंबर {line_no} पर आपकी {secret_type} खुली पड़ी है। यहाँ से कोई भी जाकर आपका डेटा या पासवर्ड क्रैक कर सकता है। इसे तुरंत सर्वर के एनवायरनमेंट वेरिएबल में शिफ्ट करें।",
                    "remediation_code": "# Never hardcode secrets in client/public files.\n# Load from backend environment variables:\nimport os\nSECRET_KEY = os.environ.get('SECURE_SECRET_KEY')"
                })
    return findings
