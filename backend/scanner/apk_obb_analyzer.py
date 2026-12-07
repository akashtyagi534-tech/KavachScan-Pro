import io
import re
import zipfile
from scanner.secrets_engine import scan_text_for_secrets
from scanner.eof_analyzer import analyze_eof


DANGEROUS_PERMISSIONS = [
    "READ_SMS",
    "RECEIVE_SMS",
    "SEND_SMS",
    "READ_CONTACTS",
    "RECORD_AUDIO",
    "CAMERA",
    "ACCESS_FINE_LOCATION",
    "READ_EXTERNAL_STORAGE",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
]


def analyze_archive_bundle_detailed(file_bytes: bytes, filename: str) -> dict:
    """Inspect an APK/OBB/ZIP bundle non-destructively and return findings + X-Ray metadata."""
    findings: list[dict] = []
    manifest_flags: list[str] = []
    extracted_urls: list[str] = []
    native_libs: list[str] = []
    dex_files: list[str] = []
    permissions_found: list[str] = []
    obb_databases: list[str] = []
    signing_entries: list[str] = []
    package_name = "Unknown Package"
    secret_count = 0

    # 1. EOF / Overlay Check on outer APK/OBB/ZIP
    findings.extend(analyze_eof(file_bytes, filename))

    if not zipfile.is_zipfile(io.BytesIO(file_bytes)):
        # Scan raw non-ZIP binary strings (e.g., standalone OBB blob)
        sample = file_bytes[:600_000].decode("utf-8", errors="ignore")
        raw_secrets = scan_text_for_secrets(sample, filename)
        secret_count += len(raw_secrets)
        findings.extend(raw_secrets)
        return {
            "findings": findings,
            "xray_modules": _build_apk_xray_modules(
                filename=filename,
                package_name=package_name,
                manifest_flags=["Raw Binary / Non-ZIP OBB Blob"],
                extracted_urls=extracted_urls,
                native_libs=native_libs,
                dex_files=dex_files,
                permissions_found=permissions_found,
                obb_databases=obb_databases,
                signing_entries=signing_entries,
                secret_count=secret_count,
                findings=findings,
            ),
        }

    with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
        names = zf.namelist()

        # Signing / ProGuard / Obfuscation check
        for m in names:
            lm = m.lower()
            if lm.startswith("meta-inf/") and lm.endswith((".rsa", ".dsa", ".ec", ".sf")):
                signing_entries.append(m)
            if lm.endswith(".so"):
                native_libs.append(m)
            if lm.endswith(".dex"):
                dex_files.append(m)

        # Check APK Manifest flags (binary or text search)
        if "AndroidManifest.xml" in names:
            manifest_raw = zf.read("AndroidManifest.xml")
            stripped_ascii = "".join(chr(b) if 32 <= b <= 126 else " " for b in manifest_raw)

            pkg_match = re.search(r"com\.[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+", stripped_ascii)
            if pkg_match:
                package_name = pkg_match.group(0)
                manifest_flags.append(f"Package: {package_name}")

            for perm in DANGEROUS_PERMISSIONS:
                if perm.encode("ascii") in manifest_raw or perm in stripped_ascii:
                    permissions_found.append(perm)
                    manifest_flags.append(f"Perm: {perm}")

            high_risk_perms = [
                p for p in permissions_found
                if p in ("READ_SMS", "RECEIVE_SMS", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES")
            ]
            if high_risk_perms:
                joined = ", ".join(high_risk_perms)
                findings.append({
                    "severity": "High",
                    "category": "AndroidManifest Permissions",
                    "title_en": f"High-Risk Permissions in Manifest ({joined})",
                    "title_hi": f"खतरनाक Android परमिशन मांगी गई हैं ({joined})",
                    "exact_location": f"{filename} -> AndroidManifest.xml",
                    "masked_preview": joined,
                    "attack_risk_en": "Sensitive permissions such as READ_SMS or SYSTEM_ALERT_WINDOW increase OTP/overlay abuse surface if unprotected.",
                    "attack_risk_hi": f"इस APK में {joined} जैसी संवेदनशील परमिशन मौजूद हैं, जिन्हें केवल ज़रूरी होने पर ही रखना चाहिए।",
                    "voice_narration_en": f"High risk permissions found in {filename}: {joined}. Audit and remove unnecessary permissions.",
                    "voice_narration_hi": f"सावधान! {filename} के मैनिफ़ेस्ट में {joined} जैसी संवेदनशील परमिशन मिली हैं।",
                    "remediation_code": "<!-- Remove unused high-risk <uses-permission> declarations in AndroidManifest.xml -->",
                })

            if b"debuggable" in manifest_raw and b"\x01\x00\x00\x00" in manifest_raw:
                manifest_flags.append("android:debuggable=true")
                findings.append({
                    "severity": "High",
                    "category": "AndroidManifest Risk",
                    "title_en": "App Debuggable Mode Enabled",
                    "title_hi": "ऐप में Debuggable मोड चालू है",
                    "exact_location": f"{filename} -> AndroidManifest.xml",
                    "masked_preview": 'android:debuggable="true"',
                    "attack_risk_en": "Debuggable builds allow runtime memory inspection via ADB on physical devices.",
                    "attack_risk_hi": "Debuggable मोड चालू होने से USB/ADB के ज़रिए ऐप की मेमोरी और लोकल डेटा चेक किया जा सकता है।",
                    "voice_narration_en": f"High risk in {filename}. Debuggable mode is enabled in AndroidManifest. Set debuggable to false for release builds.",
                    "voice_narration_hi": f"सावधान! {filename} के मैनिफ़ेस्ट में डीबगेबल मोड चालू है। रिलीज़ बिल्ड में इसे फॉल्स करें।",
                    "remediation_code": '<application android:debuggable="false" android:allowBackup="false" ... />',
                })

            if b"usesCleartextTraffic" in manifest_raw:
                manifest_flags.append("usesCleartextTraffic=true")
                findings.append({
                    "severity": "Medium",
                    "category": "Network Security",
                    "title_en": "Cleartext HTTP Traffic Permitted",
                    "title_hi": "बिना एन्क्रिप्शन (HTTP) ट्रैफ़िक की अनुमति है",
                    "exact_location": f"{filename} -> AndroidManifest.xml",
                    "masked_preview": 'android:usesCleartextTraffic="true"',
                    "attack_risk_en": "Passwords and tokens sent over unencrypted HTTP can be sniffed on public Wi-Fi.",
                    "attack_risk_hi": "पब्लिक वाई-फ़ाई पर कोई भी आपके ऐप के HTTP ट्रैफ़िक को बीच में पढ़ सकता है।",
                    "voice_narration_en": "Warning. Cleartext HTTP traffic is allowed. Enforce HTTPS only.",
                    "voice_narration_hi": "चेतावनी! इस ऐप में बिना एन्क्रिप्शन वाले एच-टी-टी-पी ट्रैफ़िक की अनुमति है। केवल एच-टी-टी-पी-एस चालू करें।",
                    "remediation_code": '<application android:usesCleartextTraffic="false" android:networkSecurityConfig="@xml/network_security_config" ... />',
                })

            if b"allowBackup" in manifest_raw and b"networkSecurityConfig" not in manifest_raw:
                manifest_flags.append("Missing networkSecurityConfig")
                findings.append({
                    "severity": "Low",
                    "category": "Network Security",
                    "title_en": "Custom network_security_config.xml Not Configured",
                    "title_hi": "कस्टम network_security_config.xml कॉन्फ़िगर नहीं है",
                    "exact_location": f"{filename} -> AndroidManifest.xml",
                    "masked_preview": "networkSecurityConfig missing",
                    "attack_risk_en": "Adding explicit cleartext-disable and certificate pinning XML strengthens API transport security.",
                    "attack_risk_hi": "network_security_config.xml लगाने से क्लियर-टेक्स्ट ट्रैफ़िक ब्लॉक होता है और API सुरक्षित रहती है।",
                    "voice_narration_en": "Network security config XML is missing in AndroidManifest.",
                    "voice_narration_hi": "इस APK में network_security_config.xml नहीं लगा है, इसे जोड़कर HTTPS पिनिंग चालू करें।",
                    "remediation_code": '<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>',
                })

        if native_libs:
            manifest_flags.append(f"Native .so Libs: {len(native_libs)}")
        if dex_files:
            manifest_flags.append(f"DEX Files: {', '.join(dex_files[:4])}")
        if signing_entries:
            manifest_flags.append(f"Signed ({len(signing_entries)} META-INF certs)")
        else:
            manifest_flags.append("Unsigned Archive")

        # Check OBB unencrypted SQLite databases or config files & embedded URLs/secrets
        for member in names:
            lower_m = member.lower()
            if lower_m.endswith((".db", ".sqlite", ".sqlite3")):
                obb_databases.append(member)
                findings.append({
                    "severity": "High",
                    "category": "Unencrypted Database in Bundle",
                    "title_en": f"Unencrypted SQLite Database Found ({member})",
                    "title_hi": f"बिना पासवर्ड का SQLite डेटाबेस मिला ({member})",
                    "exact_location": f"{filename} -> {member}",
                    "masked_preview": member,
                    "attack_risk_en": "Anyone extracting this APK/OBB archive can open this SQLite database directly and read all tables.",
                    "attack_risk_hi": "कोई भी इस APK या OBB फ़ाइल को अनज़िप करके सीधे इस डेटाबेस के अंदर का सारा डेटा पढ़ सकता है।",
                    "voice_narration_en": f"High risk! Unencrypted database {member} found inside {filename}. Encrypt it with SQLCipher.",
                    "voice_narration_hi": f"सावधान! {filename} के अंदर {member} नाम का बिना एन्क्रिप्शन वाला डेटाबेस मिला है, जिसे कोई भी खोलकर पढ़ सकता है।",
                    "remediation_code": "// Encrypt SQLite databases using SQLCipher before bundling.",
                })

            # Scan DEX, XML, JSON, INI, JS, ENV, SO strings
            if lower_m.endswith((".dex", ".xml", ".json", ".ini", ".yaml", ".yml", ".env", ".js", ".properties", ".so")):
                try:
                    raw_bytes = zf.read(member)[:1_500_000]
                    decoded = raw_bytes.decode("utf-8", errors="ignore")
                    sec_hits = scan_text_for_secrets(decoded, f"{filename} -> {member}")
                    secret_count += len(sec_hits)
                    findings.extend(sec_hits)

                    for u_match in re.findall(r"https?://[a-zA-Z0-9.-]+(?:/[a-zA-Z0-9._/?=&-]*)?", decoded):
                        if (
                            "schemas.android.com" not in u_match
                            and "w3.org" not in u_match
                            and "apache.org" not in u_match
                            and u_match not in extracted_urls
                        ):
                            extracted_urls.append(u_match[:140])
                            if len(extracted_urls) >= 25:
                                break
                except Exception:
                    continue

    return {
        "findings": findings,
        "xray_modules": _build_apk_xray_modules(
            filename=filename,
            package_name=package_name,
            manifest_flags=manifest_flags,
            extracted_urls=extracted_urls,
            native_libs=native_libs,
            dex_files=dex_files,
            permissions_found=permissions_found,
            obb_databases=obb_databases,
            signing_entries=signing_entries,
            secret_count=secret_count,
            findings=findings,
        ),
    }


def _build_apk_xray_modules(
    filename: str,
    package_name: str,
    manifest_flags: list[str],
    extracted_urls: list[str],
    native_libs: list[str],
    dex_files: list[str],
    permissions_found: list[str],
    obb_databases: list[str],
    signing_entries: list[str],
    secret_count: int,
    findings: list[dict],
) -> dict:
    crit = sum(1 for f in findings if f.get("severity") == "Critical")
    has_flutter = any("libflutter" in x or "libapp.so" in x for x in native_libs)
    has_rn = any("libhermes" in x or "libreactnative" in x for x in native_libs)
    tech_stack = []
    if has_flutter:
        tech_stack.append("Flutter (libflutter.so / libapp.so)")
    if has_rn:
        tech_stack.append("React Native (Hermes)")
    if dex_files:
        tech_stack.append(f"Android DEX ({len(dex_files)})")
    if signing_entries:
        tech_stack.append("APK Signature Present")
    if not tech_stack:
        tech_stack.append("APK / OBB Binary Archive")

    return {
        "server_origin": {
            "hostname": extracted_urls[0] if extracted_urls else f"Local Bundle ({filename})",
            "server_ip": "APK / OBB Static Binary X-Ray",
            "cloud_provider": package_name,
            "ssl_active": not any("Cleartext" in f.get("title_en", "") for f in findings),
            "tech_stack": tech_stack,
        },
        "github_public_audit": {
            "is_public": False,
            "owner_warning_hi": (
                f"खतरा! इस APK/OBB बाइनरी में {secret_count} हार्डकोडेड API Keys/Secrets मिले हैं!"
                if secret_count > 0
                else "बढ़िया! इस APK/OBB बाइनरी में कोई हार्डकोडेड API Key लीक नहीं मिली।"
            ),
            "owner_warning_en": (
                f"ALERT! Found {secret_count} hardcoded API keys/secrets inside binary archive."
                if secret_count > 0
                else "Clean! Zero hardcoded API keys detected inside binary archive."
            ),
            "exposed_files": obb_databases,
        },
        "data_leak_check": {
            "all_data_exposed": crit > 0 or secret_count > 0 or len(obb_databases) > 0,
            "cors_wildcard": False,
            "firebase_open_db": any("firebaseio.com" in u for u in extracted_urls),
            "verdict_hi": (
                "चेतावनी! बाइनरी के अंदर संवेदनशील डेटाबेस, ओवरले या सीक्रेट कीज़ मिली हैं।"
                if (crit > 0 or secret_count > 0 or obb_databases)
                else "बाइनरी आर्काइव के अंदर कोई खुला डेटाबेस नहीं मिला।"
            ),
            "verdict_en": (
                "Warning! Sensitive keys, unencrypted DBs, or overlay data found in archive."
                if (crit > 0 or secret_count > 0 or obb_databases)
                else "No unencrypted database found inside archive."
            ),
        },
        "reverse_engineering": {
            "package_name": package_name,
            "manifest_flags": manifest_flags or ["Standard APK Bundle"],
            "permissions": permissions_found,
            "extracted_api_urls": extracted_urls,
            "native_libs": native_libs[:20],
            "dex_files": dex_files,
            "signing_entries": signing_entries[:10],
            "hardcoded_keys_found": secret_count,
            "flutter_detected": has_flutter,
            "react_native_detected": has_rn,
        },
    }


def analyze_archive_bundle(file_bytes: bytes, filename: str) -> list[dict]:
    """Backward-compatible wrapper returning only the findings list."""
    return analyze_archive_bundle_detailed(file_bytes, filename)["findings"]
