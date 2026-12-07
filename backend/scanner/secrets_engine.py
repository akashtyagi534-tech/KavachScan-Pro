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


ROTATION_PLAYBOOK = {
    "Google / Gemini / Maps API Key": {
        "provider": "Google Cloud / AI Studio",
        "revoke_url": "https://console.cloud.google.com/apis/credentials",
        "steps_hi": [
            "Google Cloud Console -> APIs & Services -> Credentials kholen",
            "Leaked AIza... key ko Delete/Regenerate karein aur HTTP Referrer ya Android SHA-1 restriction lagayein",
            "Nayi key sirf backend Render Environment Variables (GEMINI_API_KEY) mein save karein",
        ],
        "steps_en": [
            "Open Google Cloud Console -> APIs & Services -> Credentials",
            "Delete/Regenerate the leaked AIza... key and apply HTTP referrer or Android SHA-1 restrictions",
            "Store the rotated key exclusively in server environment variables",
        ],
    },
    "GitHub Personal Access Token": {
        "provider": "GitHub Developer Settings",
        "revoke_url": "https://github.com/settings/tokens",
        "steps_hi": [
            "GitHub Settings -> Developer Settings -> Personal Access Tokens par jayein",
            "Exposed ghp_ token ko turant Revoke karein aur fine-grained minimal-scope token banayein",
            "Git commit history se token hatane ke liye BFG Repo-Cleaner ya git filter-repo chalayein",
        ],
        "steps_en": [
            "Open GitHub Settings -> Developer Settings -> Personal Access Tokens",
            "Immediately revoke the exposed ghp_ token and issue a minimal-scope fine-grained token",
            "Scrub leaked history if committed to a public branch and enable GitHub Secret Scanning",
        ],
    },
    "Razorpay Live Key": {
        "provider": "Razorpay Dashboard",
        "revoke_url": "https://dashboard.razorpay.com/app/website-app-settings/api-keys",
        "steps_hi": [
            "Razorpay Dashboard -> Settings -> API Keys mein jakar Regenerate Key karein",
            "Webhook Secret bhi rotate karein aur server-side HMAC signature verify lagayein",
        ],
        "steps_en": [
            "Open Razorpay Dashboard -> Settings -> API Keys and regenerate live credentials",
            "Rotate webhook secrets and enforce HMAC-SHA256 signature verification on backend",
        ],
    },
    "Stripe Live Secret Key": {
        "provider": "Stripe Developers Dashboard",
        "revoke_url": "https://dashboard.stripe.com/apikeys",
        "steps_hi": [
            "Stripe Dashboard -> Developers -> API Keys par jakar sk_live_ key Roll/Revoke karein",
            "Kabhi bhi sk_live_ key APK, JS bundle, ya frontend code mein mat rakhein",
        ],
        "steps_en": [
            "Open Stripe Dashboard -> Developers -> API Keys and roll/revoke the sk_live_ key",
            "Keep secret keys strictly on server backend; use publishable pk_ keys on client",
        ],
    },
    "AWS Access Key ID": {
        "provider": "AWS IAM Console",
        "revoke_url": "https://console.aws.amazon.com/iam/home#/security_credentials",
        "steps_hi": [
            "AWS IAM -> Users -> Security Credentials mein AKIA key ko turant Inactive/Delete karein",
            "CloudTrail logs check karein ki koi unauthorized API call to nahi hui",
        ],
        "steps_en": [
            "Open AWS IAM -> Users -> Security Credentials and deactivate/delete the AKIA key",
            "Audit AWS CloudTrail for any unexpected calls and move to short-lived IAM Roles",
        ],
    },
    "Telegram Bot Token": {
        "provider": "Telegram @BotFather",
        "revoke_url": "https://t.me/BotFather",
        "steps_hi": [
            "Telegram par @BotFather ko /revoke command bhejkar naya bot token generate karein",
            "Naya token sirf backend TELEGRAM_BOT_TOKEN env variable mein daalein",
        ],
        "steps_en": [
            "Send /revoke to @BotFather on Telegram to invalidate the leaked bot token",
            "Store the new token solely inside server-side TELEGRAM_BOT_TOKEN env",
        ],
    },
    "Database Connection String": {
        "provider": "Database Provider (PostgreSQL / MongoDB / MySQL)",
        "revoke_url": "https://dashboard.render.com/",
        "steps_hi": [
            "Database user password turant change karein aur IP allowlist enable karein",
            "DATABASE_URL sirf server environment secret mein rakhein",
        ],
        "steps_en": [
            "Immediately rotate the database user password and enforce TLS + IP allowlisting",
            "Store DATABASE_URL strictly in server environment secrets",
        ],
    },
}


def build_rotation_playbook(findings: list[dict]) -> list[dict]:
    """Generate provider-specific secret rotation playbooks from scan findings."""
    matched = []
    seen_providers = set()
    for f in findings:
        title = f"{f.get('title_en', '')} {f.get('category', '')}"
        for key_label, info in ROTATION_PLAYBOOK.items():
            if key_label.split()[0].lower() in title.lower() and key_label not in seen_providers:
                seen_providers.add(key_label)
                matched.append({"secret_type": key_label, **info})
    if not matched:
        for key_label, info in list(ROTATION_PLAYBOOK.items())[:4]:
            matched.append({"secret_type": key_label, **info})
    return matched
