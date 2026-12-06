import io
import zipfile
from scanner.secrets_engine import scan_text_for_secrets
from scanner.eof_analyzer import analyze_eof

def analyze_archive_bundle(file_bytes: bytes, filename: str) -> list[dict]:
    findings = []
    # 1. EOF / Overlay Check on outer APK/OBB/ZIP
    findings.extend(analyze_eof(file_bytes, filename))

    if not zipfile.is_zipfile(io.BytesIO(file_bytes)):
        return findings

    with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
        names = zf.namelist()

        # Check APK Manifest flags (binary or text search)
        if "AndroidManifest.xml" in names:
            manifest_raw = zf.read("AndroidManifest.xml")
            if b"debuggable" in manifest_raw and b"\x01\x00\x00\x00" in manifest_raw:
                findings.append({
                    "severity": "High",
                    "category": "AndroidManifest Risk",
                    "title_en": "App Debuggable Mode Enabled",
                    "title_hi": "ऐप में Debuggable मोड चालू है",
                    "exact_location": f"{filename} -> AndroidManifest.xml",
                    "masked_preview": "android:debuggable=\"true\"",
                    "attack_risk_en": "Attackers can attach a debugger or Frida via USB/ADB to inspect memory and bypass login checks.",
                    "attack_risk_hi": "Debuggable मोड चालू होने से कोई भी USB/ADB या Frida लगाकर ऐप की मेमोरी और पासवर्ड चेक बायपास कर सकता है।",
                    "voice_narration_en": f"High risk in {filename}. Debuggable mode is enabled in AndroidManifest. Set debuggable to false for release builds.",
                    "voice_narration_hi": f"सावधान! {filename} के मैनिफ़ेस्ट में डीबगेबल मोड चालू है। इससे कोई भी आपके ऐप का अंदरूनी डेटा पढ़ सकता है। रिलीज़ बिल्ड में इसे फॉल्स करें।",
                    "remediation_code": "<application android:debuggable=\"false\" android:allowBackup=\"false\" ... />"
                })

            if b"usesCleartextTraffic" in manifest_raw:
                findings.append({
                    "severity": "Medium",
                    "category": "Network Security",
                    "title_en": "Cleartext HTTP Traffic Permitted",
                    "title_hi": "बिना एन्क्रिप्शन (HTTP) ट्रैफ़िक की अनुमति है",
                    "exact_location": f"{filename} -> AndroidManifest.xml",
                    "masked_preview": "android:usesCleartextTraffic=\"true\"",
                    "attack_risk_en": "Passwords and tokens sent over HTTP can be sniffed on public Wi-Fi.",
                    "attack_risk_hi": "पब्लिक वाई-फ़ाई पर कोई भी आपके ऐप के पासवर्ड और टोकन बीच में ही पकड़ सकता है।",
                    "voice_narration_en": "Warning. Cleartext HTTP traffic is allowed. Enforce HTTPS only.",
                    "voice_narration_hi": "चेतावनी! इस ऐप में बिना एन्क्रिप्शन वाले एच-टी-टी-पी ट्रैफ़िक की अनुमति है, जिससे पासवर्ड चोरी हो सकता है। केवल एच-टी-टी-पी-एस चालू करें।",
                    "remediation_code": "<application android:usesCleartextTraffic=\"false\" ... />"
                })

        # Check OBB unencrypted SQLite databases or config files
        for member in names:
            lower_m = member.lower()
            if lower_m.endswith((".db", ".sqlite", ".sqlite3")):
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
                    "remediation_code": "// Encrypt SQLite databases using SQLCipher before bundling."
                })

            # Scan DEX, XML, JSON, INI, JS, ENV, SO strings
            if lower_m.endswith((".dex", ".xml", ".json", ".ini", ".yaml", ".yml", ".env", ".js", ".properties", ".so")):
                try:
                    raw_bytes = zf.read(member)[:1_500_000]
                    decoded = raw_bytes.decode("utf-8", errors="ignore")
                    findings.extend(scan_text_for_secrets(decoded, f"{filename} -> {member}"))
                except Exception:
                    continue

    return findings
