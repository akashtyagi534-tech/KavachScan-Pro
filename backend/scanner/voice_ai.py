import base64
import io
import json
import re
import struct
import httpx

from scanner.checks_500_registry import CHECKS_500_BY_ID


PEER_SYSTEM_PERSONA = (
    "Tu KavachScan Pro Max ka warm, sharp aur bharosemand Indian senior cybersecurity engineer dost hai. "
    "User kuch bhi pooch sakta hai: scanned website/APK loopholes, duplicate admin panel kaise jud sakta hai aur usko kaise prevent karein, "
    "coding help (FastAPI, Node.js, Flutter, Nginx, SQL), ya koi bhi general cybersecurity sawaal. "
    "Hamesha natural, conversational Hinglish/Hindi mein sidha bade bhai/dost ki tarah jawab de ('Dekho bhai, is API mein ye exact loophole hai...') — "
    "zero robotic ya textbook language. Har technical jawab mein clear defensive architecture, practical explanation aur ready-to-paste fix code de. "
    "Kabhi bhi weaponized offensive attack script ya unauthorized exploit payload mat dena — sirf authorized defensive audit aur security remediation code de."
)

PITCH_SYSTEM_PERSONA = (
    "Tu ek CXO-level Indian Cybersecurity Consultant hai jo business owner / client ko meeting mein samjha raha hai. "
    "Simple Hinglish/English mix mein samjha: (1) Data breach hone par estimated financial loss (₹ INR aur $ USD mein), "
    "(2) India ke DPDP Act 2023 aur CERT-In 6-hour incident reporting compliance impact, "
    "(3) Brand reputation aur duplicate clone risk, aur (4) Turant patch karke 100/100 Security Seal lene ka ROI."
)


def _pcm_to_wav_b64(pcm_bytes: bytes, sample_rate: int = 24000, channels: int = 1, bits: int = 16) -> str:
    """Wrap raw 16-bit PCM audio from Gemini TTS in a standard RIFF WAV container."""
    byte_rate = sample_rate * channels * (bits // 8)
    block_align = channels * (bits // 8)
    data_size = len(pcm_bytes)
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        36 + data_size,
        b"WAVE",
        b"fmt ",
        16,
        1,
        channels,
        sample_rate,
        byte_rate,
        block_align,
        bits,
        b"data",
        data_size,
    )
    return base64.b64encode(header + pcm_bytes).decode("ascii")


async def call_gemini_with_failover(
    keys: list[tuple[int, str]],
    model_name: str,
    contents: list[dict],
    failover_enabled: bool = True,
    system_instruction: str | None = None,
    generation_config: dict | None = None,
) -> dict:
    """Invoke Gemini generateContent across configured key slots with automatic failover."""
    if not keys:
        return {"ok": False, "error": "No AI API keys configured"}

    slots_to_try = keys if failover_enabled else keys[:1]
    effective_model = model_name or "gemini-2.5-flash"
    if effective_model == "gemini-4-hydrogen":
        effective_model = "gemini-2.5-flash"

    payload: dict = {"contents": contents}
    if system_instruction:
        payload["systemInstruction"] = {"parts": [{"text": system_instruction}]}
    if generation_config:
        payload["generationConfig"] = generation_config

    last_err = "Unknown AI error"
    async with httpx.AsyncClient(timeout=22.0) as client:
        for slot, api_key in slots_to_try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{effective_model}:generateContent?key={api_key}"
            try:
                resp = await client.post(url, json=payload)
                if resp.status_code == 200:
                    data = resp.json()
                    cands = data.get("candidates") or []
                    if cands:
                        return {
                            "ok": True,
                            "slot_used": slot,
                            "model": effective_model,
                            "raw": data,
                        }
                last_err = f"HTTP {resp.status_code}: {resp.text[:160]}"
            except Exception as e:
                last_err = str(e)[:160]
                continue

    return {"ok": False, "error": last_err}


def _extract_text(raw: dict) -> str:
    try:
        parts = raw["candidates"][0]["content"]["parts"]
        return "\n".join(p["text"] for p in parts if "text" in p).strip()
    except Exception:
        return ""


def _find_chk_items_in_question(question: str) -> list[dict]:
    hits: list[dict] = []
    for num_str in re.findall(r"(?i)\bchk[-\s_]?(\d{1,3})\b", question or ""):
        num = int(num_str)
        if 1 <= num <= 500:
            cid = f"CHK-{num:03d}"
            item = CHECKS_500_BY_ID.get(cid)
            if item and item not in hits:
                hits.append(item)
    return hits[:4]


def _find_best_matching_finding(question: str, findings: list[dict]) -> dict | None:
    if not findings:
        return None
    q_tokens = {w for w in question.lower().replace("/", " ").replace(".", " ").split() if len(w) > 2}
    best_f = None
    best_hits = 0
    for f in findings:
        hay = " ".join([
            str(f.get("title_en", "")),
            str(f.get("title_hi", "")),
            str(f.get("category", "")),
            str(f.get("exact_location", "")),
            str(f.get("attack_risk_en", "")),
        ]).lower()
        hits = sum(1 for tok in q_tokens if tok in hay)
        if hits > best_hits:
            best_hits = hits
            best_f = f
    return best_f or findings[0]


def _build_local_hinglish_fallback(
    question: str,
    target_name: str,
    security_score: int,
    findings: list[dict],
    pitch_mode: bool = False,
    xray_modules: dict | None = None,
) -> tuple[str, str]:
    """Question-aware, non-repetitive warm Hinglish security advisor engine."""
    q_clean = (question or "").strip()
    q_lower = q_clean.lower()
    xm = xray_modules or {}
    rev = xm.get("reverse_engineering") or {}
    perms = rev.get("permissions_found") or xm.get("permissions") or []
    urls = rev.get("extracted_api_urls") or xm.get("api_urls") or []
    flags = rev.get("manifest_flags") or []

    if pitch_mode:
        crit = sum(1 for f in findings if f.get("severity") == "Critical")
        high = sum(1 for f in findings if f.get("severity") == "High")
        est_inr = "₹15 Lakh – ₹1.2 Crore+" if (crit > 0 or high > 0) else "₹2 Lakh – ₹8 Lakh"
        est_usd = "$18,000 – $145,000+" if (crit > 0 or high > 0) else "$2,500 – $10,000"
        ans = (
            f"Namaste! '{target_name}' ka live security audit score {security_score}/100 aaya hai "
            f"({crit} Critical, {high} High risks). Sawaal \"{q_clean or 'Business impact'}\" ke context mein: "
            f"agar koi khuli API ya key breach hoti hai toh estimated impact {est_inr} ({est_usd}) tak ja sakta hai, "
            "aur India ke DPDP Act 2023 + CERT-In 6-hour reporting rules ke tehat heavy compliance penalty aa sakti hai. "
            "KavachScan Fix Pack se aaj hi server JWT lock, headers aur secret rotation apply karke score 100/100 kar sakte hain."
        )
        code = (
            "# Executive Remediation Checklist\n"
            "1. Rotate any exposed API keys / tokens immediately\n"
            "2. Enable Server-Side JWT + RBAC Middleware on /api/*\n"
            "3. Restrict CORS + Enable HSTS, CSP, X-Frame-Options"
        )
        return ans, code

    matched = _find_best_matching_finding(q_clean, findings)
    chk_hits = _find_chk_items_in_question(q_clean)
    if chk_hits:
        parts_txt = []
        for ch in chk_hits:
            parts_txt.append(f"{ch['id']} ({ch['category']}): {ch['title']} [{ch['default_severity']} Risk]")
        joined_chk = " | ".join(parts_txt)
        primary = chk_hits[0]
        ans = (
            f"Dekho bhai, 500-Point Audit Registry mein {joined_chk} check karta hai ki '{target_name}' par "
            f"'{primary['title']}' secure hai ya nahi. Agar yeh fail hota hai toh severity {primary['default_severity']} rehti hai. "
            "Neeche iska ready-to-paste fix patch diya hai — lagakar Audit-500 re-run karo!"
        )
        return ans, str(primary["fix_code"])

    finding_titles = ", ".join(
        str(f.get("title_en") or f.get("title_hi") or "Issue") for f in findings[:3]
    ) or "None"

    if any(k in q_lower for k in ("duplicate", "clone", "admin", "panel", "fake")):
        loc = (matched or {}).get("exact_location", target_name)
        ans = (
            f"Bhai, aapne poocha \"{q_clean}\" — dekho '{target_name}' (Score: {security_score}/100) mein agar admin APIs par server-side JWT + role check miss ho "
            f"(jaise '{loc}' par), toh koi external clone UI direct backend endpoints se connect hone ka risk bana sakta hai. "
            f"Abhi scan mein {len(findings)} finding(s) hain ({finding_titles}). Solution simple hai: har admin route par Bearer JWT verify + RBAC check + strict CORS origin allowlist lagao."
        )
        code = (
            "def require_master_admin(user = Depends(verify_jwt)):\n"
            "    if user.get('role') != 'MASTER_ADMIN':\n"
            "        raise HTTPException(status_code=403, detail='Forbidden')\n"
            "    return user"
        )
        return ans, code

    if any(k in q_lower for k in ("payment", "wallet", "razorpay", "stripe", "upi", "amount", "fee")):
        ans = (
            f"Dekho bhai, '{q_clean}' ke liye sabse zaroori rule yeh hai: '{target_name}' ke wallet/payment flow mein kabhi frontend se aane wale amount ya status par trust mat karo. "
            "Hamesha backend DB se order price fetch karo, Razorpay/Stripe webhook HMAC-SHA256 signature verify karo aur idempotency key enforce karo."
        )
        code = (
            "import hmac, hashlib\n"
            "expected = hmac.new(WEBHOOK_SECRET.encode(), raw_body, hashlib.sha256).hexdigest()\n"
            "if not hmac.compare_digest(expected, x_razorpay_signature):\n"
            "    raise HTTPException(status_code=401, detail='Invalid webhook signature')"
        )
        return ans, code

    if any(k in q_lower for k in ("jwt", "auth", "token", "login", "session", "cookie", "idor", "rbac")):
        ans = (
            f"Bhai aapke sawaal \"{q_clean}\" ka sidha jawab: '{target_name}' mein Auth/IDOR rokne ke liye har API route par token verify ke saath-saath ownership check (`record.user_id == token.sub`) zaroori hai. "
            f"Cookies ko `HttpOnly; Secure; SameSite=Strict` rakho aur JWT mein explicit `algorithms=['HS256']` enforce karo."
        )
        code = (
            "payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'], options={'require': ['exp', 'sub']})\n"
            "if target_row.owner_id != payload['sub'] and payload.get('role') != 'ADMIN':\n"
            "    raise HTTPException(status_code=403, detail='IDOR Blocked')"
        )
        return ans, code

    if any(k in q_lower for k in ("firebase", "supabase", "database", "db", "sql", "firestore", "bucket", "s3")):
        ans = (
            f"Sawaal \"{q_clean}\" par dhyan do bhai: '{target_name}' (Score: {security_score}/100) mein agar client JS ya APK mein Firebase/Supabase/DB config mila hai "
            "aur database rules open hain, toh bina auth ke records read ho sakte hain. Firestore/RTDB mein `auth != null` lagao aur Supabase par RLS (Row Level Security) ON rakho."
        )
        code = (
            "// Firestore Secure Rule\n"
            "rules_version = '2';\n"
            "service cloud.firestore {\n"
            "  match /databases/{db}/documents/{userId} {\n"
            "    allow read, write: if request.auth != null && request.auth.uid == userId;\n"
            "  }\n"
            "}"
        )
        return ans, code

    if any(k in q_lower for k in ("apk", "obb", "manifest", "permission", "debug", "backup", "android", "exported")):
        perm_str = ", ".join(str(p) for p in perms[:5]) or "scanned binary permissions"
        flag_str = ", ".join(str(fl) for fl in flags[:4]) or "manifest flags"
        url_str = ", ".join(str(u) for u in urls[:3]) or target_name
        ans = (
            f"Dekho bhai APK/Binary analysis ('{target_name}', Score {security_score}/100): tumhara sawaal tha \"{q_clean}\". "
            f"Detected manifest/permissions ({perm_str}; flags: {flag_str}) aur embedded endpoints ({url_str}) ko release build mein harden karna zaroori hai — "
            "`debuggable=false`, `allowBackup=false`, `usesCleartextTraffic=false` aur Certificate Pinning (`network_security_config.xml`) lagao."
        )
        code = (
            '<application android:debuggable="false" android:allowBackup="false"\n'
            '  android:usesCleartextTraffic="false" android:networkSecurityConfig="@xml/network_security_config"/>'
        )
        return ans, code

    if any(k in q_lower for k in ("cors", "header", "hsts", "csp", "ssl", "tls", "https", "xss", "clickjacking")):
        ans = (
            f"Bhai \"{q_clean}\" ke baare mein: '{target_name}' par strong browser defense ke liye wildcard `Access-Control-Allow-Origin: *` hata ke exact frontend domain allow karo, "
            "aur `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options: DENY` headers add karo."
        )
        code = (
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
            'add_header X-Frame-Options "DENY" always;\n'
            'add_header X-Content-Type-Options "nosniff" always;'
        )
        return ans, code

    if matched:
        loc = matched.get("exact_location", target_name)
        t_hi = matched.get("title_hi") or matched.get("title_en") or "Exposure"
        risk = matched.get("attack_risk_hi") or matched.get("attack_risk_en") or ""
        fix_code = matched.get("remediation_code") or "# Enforce server auth + environment isolation"
        ans = (
            f"Dekho bhai, aapne poocha \"{q_clean}\". '{target_name}' (Score: {security_score}/100, Total {len(findings)} findings) mein sabse relevant point '{loc}' par mila hai: {t_hi}. "
            f"{risk} Saare top issues: {finding_titles}. Neeche diya fix code lagakar Hacker-Eye / Re-Test se turant verify kar lo."
        )
        return ans, str(fix_code)

    url_hint = f" (discovered APIs: {', '.join(str(u) for u in urls[:3])})" if urls else ""
    ans = (
        f"Bhai, tumhara sawaal tha \"{q_clean}\" — abhi '{target_name}' ka live score {security_score}/100 hai{url_hint} aur zero active findings record hue hain. "
        "Next step: inside-login endpoints check karne ke liye Home par 'Session Vault' mein JWT/Cookie dalkar Hacker-Eye Deep X-Ray run karo aur strict CORS + HSTS active rakho."
    )
    code = (
        "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n"
        "add_header X-Content-Type-Options \"nosniff\" always;"
    )
    return ans, code


async def generate_copilot_reply(
    question: str,
    target_name: str,
    target_type: str,
    security_score: int,
    findings: list[dict],
    xray_modules: dict,
    keys: list[tuple[int, str]],
    model_name: str,
    failover_enabled: bool = True,
    pitch_mode: bool = False,
) -> dict:
    system_prompt = PITCH_SYSTEM_PERSONA if pitch_mode else PEER_SYSTEM_PERSONA
    chk_context = _find_chk_items_in_question(question)
    chk_json = json.dumps(chk_context, ensure_ascii=False) if chk_context else "[]"
    user_prompt = (
        f"Target: {target_name} ({target_type}) | Security Score: {security_score}/100\n"
        f"User Question: {question}\n"
        f"Matched 500-Check Registry Items: {chk_json}\n"
        f"Summary Findings ({len(findings)}): {json.dumps(findings[:10], ensure_ascii=False)}\n"
        f"X-Ray Context: {json.dumps(xray_modules, ensure_ascii=False)[:1800]}\n\n"
        "Important: Directly answer the exact User Question above using the Target, Findings, URLs/Permissions from X-Ray Context, and any matched CHK-001..CHK-500 items. "
        "Respond in JSON with exact keys: "
        '{"answer_hinglish": "<warm peer-style Hinglish answer directly addressing User Question>", "code_snippet": "<clean defensive fix code>"}'
    )
    ai_res = await call_gemini_with_failover(
        keys=keys,
        model_name=model_name,
        contents=[{"parts": [{"text": user_prompt}]}],
        failover_enabled=failover_enabled,
        system_instruction=system_prompt,
        generation_config={"responseMimeType": "application/json"},
    )
    if ai_res["ok"]:
        raw_txt = _extract_text(ai_res["raw"])
        try:
            parsed = json.loads(raw_txt)
            ans = str(parsed.get("answer_hinglish") or raw_txt).strip()
            code = str(parsed.get("code_snippet") or "").strip()
            return {
                "ok": True,
                "source": "gemini",
                "slot_used": ai_res["slot_used"],
                "model": ai_res["model"],
                "reply": {"answer_hinglish": ans, "code_snippet": code},
            }
        except Exception:
            if raw_txt:
                return {
                    "ok": True,
                    "source": "gemini",
                    "slot_used": ai_res["slot_used"],
                    "model": ai_res["model"],
                    "reply": {"answer_hinglish": raw_txt, "code_snippet": ""},
                }

    ans, code = _build_local_hinglish_fallback(
        question=question,
        target_name=target_name,
        security_score=security_score,
        findings=findings,
        pitch_mode=pitch_mode,
        xray_modules=xray_modules,
    )
    return {
        "ok": True,
        "source": "local_peer_engine",
        "slot_used": 0,
        "model": model_name,
        "reply": {"answer_hinglish": ans, "code_snippet": code},
    }


async def synthesize_indian_male_voice(
    text: str,
    keys: list[tuple[int, str]],
    failover_enabled: bool = True,
    voice_name: str = "Charon",
) -> dict:
    """Generate warm Indian-male Hinglish speech audio via Gemini TTS, with clean client neural TTS fallback."""
    clean_text = text.strip()[:1600]
    if not clean_text:
        return {"ok": False, "detail": "Empty text"}

    tts_prompt = (
        "Read the following Hinglish cybersecurity briefing aloud in a warm, natural, "
        "confident Indian male senior engineer voice (natural pace, friendly brotherly tone, clear Hindi/English pronunciation):\n\n"
        f"{clean_text}"
    )

    if keys:
        slots = keys if failover_enabled else keys[:1]
        async with httpx.AsyncClient(timeout=20.0) as client:
            for slot, api_key in slots:
                url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-preview-tts:generateContent?key={api_key}"
                payload = {
                    "contents": [{"parts": [{"text": tts_prompt}]}],
                    "generationConfig": {
                        "responseModalities": ["AUDIO"],
                        "speechConfig": {
                            "voiceConfig": {
                                "prebuiltVoiceConfig": {"voiceName": voice_name}
                            }
                        },
                    },
                }
                try:
                    resp = await client.post(url, json=payload)
                    if resp.status_code == 200:
                        data = resp.json()
                        parts = data["candidates"][0]["content"]["parts"]
                        for p in parts:
                            inline = p.get("inlineData") or p.get("inline_data")
                            if inline and inline.get("data"):
                                mime = inline.get("mimeType") or inline.get("mime_type") or "audio/pcm"
                                raw_b64 = inline["data"]
                                if "pcm" in mime.lower() or "l16" in mime.lower():
                                    raw_bytes = base64.b64decode(raw_b64)
                                    wav_b64 = _pcm_to_wav_b64(raw_bytes)
                                    return {
                                        "ok": True,
                                        "mode": "gemini_native_audio",
                                        "slot_used": slot,
                                        "voice": voice_name,
                                        "mime_type": "audio/wav",
                                        "audio_base64": wav_b64,
                                        "text": clean_text,
                                    }
                                return {
                                    "ok": True,
                                    "mode": "gemini_native_audio",
                                    "slot_used": slot,
                                    "voice": voice_name,
                                    "mime_type": mime,
                                    "audio_base64": raw_b64,
                                    "text": clean_text,
                                }
                except Exception:
                    continue

    # Clean fallback instructing client neural TTS (hi-IN male voice parameters)
    return {
        "ok": True,
        "mode": "client_tts_fallback",
        "voice": "hi-IN-MadhurNeural",
        "locale": "hi-IN",
        "pitch": 0.95,
        "speech_rate": 0.48,
        "audio_base64": "",
        "text": clean_text,
    }


async def process_voice_question(
    audio_bytes: bytes | None,
    mime_type: str,
    transcript_hint: str,
    target_name: str,
    target_type: str,
    security_score: int,
    findings: list[dict],
    xray_modules: dict,
    keys: list[tuple[int, str]],
    model_name: str,
    failover_enabled: bool = True,
    pitch_mode: bool = False,
) -> dict:
    """Two-way voice handler: accepts audio upload or STT transcript, answers in Hinglish + returns TTS."""
    recognized_text = (transcript_hint or "").strip()

    if audio_bytes and len(audio_bytes) > 64 and keys:
        audio_b64 = base64.b64encode(audio_bytes).decode("ascii")
        mm_prompt = (
            f"Listen to the user's Hindi/Hinglish/English question about target '{target_name}' "
            f"(Score: {security_score}/100, Findings: {json.dumps(findings[:8], ensure_ascii=False)}). "
            "Return JSON: {\"transcript\": \"<what user asked>\", \"answer_hinglish\": \"<peer reply>\", \"code_snippet\": \"<fix code>\"}"
        )
        ai_res = await call_gemini_with_failover(
            keys=keys,
            model_name=model_name,
            contents=[{
                "parts": [
                    {"text": mm_prompt},
                    {"inline_data": {"mime_type": mime_type or "audio/wav", "data": audio_b64}},
                ]
            }],
            failover_enabled=failover_enabled,
            system_instruction=PITCH_SYSTEM_PERSONA if pitch_mode else PEER_SYSTEM_PERSONA,
            generation_config={"responseMimeType": "application/json"},
        )
        if ai_res["ok"]:
            raw_txt = _extract_text(ai_res["raw"])
            try:
                parsed = json.loads(raw_txt)
                recognized_text = str(parsed.get("transcript") or recognized_text or "Voice Audit Question")
                ans = str(parsed.get("answer_hinglish") or "").strip()
                code = str(parsed.get("code_snippet") or "").strip()
                tts = await synthesize_indian_male_voice(ans, keys, failover_enabled=failover_enabled)
                return {
                    "ok": True,
                    "transcript": recognized_text,
                    "reply": {"answer_hinglish": ans, "code_snippet": code},
                    "tts": tts,
                }
            except Exception:
                pass

    if not recognized_text:
        recognized_text = "Bhai is target mein sabse bada security risk kya hai aur isko fix kaise karein?"

    copilot = await generate_copilot_reply(
        question=recognized_text,
        target_name=target_name,
        target_type=target_type,
        security_score=security_score,
        findings=findings,
        xray_modules=xray_modules,
        keys=keys,
        model_name=model_name,
        failover_enabled=failover_enabled,
        pitch_mode=pitch_mode,
    )
    ans_text = copilot["reply"]["answer_hinglish"]
    tts = await synthesize_indian_male_voice(ans_text, keys, failover_enabled=failover_enabled)
    return {
        "ok": True,
        "transcript": recognized_text,
        "source": copilot.get("source"),
        "reply": copilot["reply"],
        "tts": tts,
    }


async def test_ai_slots(keys: list[tuple[int, str]], model_name: str) -> dict:
    """Live test of configured Gemini key slots for Master Admin."""
    if not keys:
        return {
            "connected": False,
            "status_label": "No Keys Configured ❌",
            "detail": "Set primary/backup keys in Admin panel or Render Environment Variables.",
        }
    res = await call_gemini_with_failover(
        keys=keys,
        model_name=model_name,
        contents=[{"parts": [{"text": "Reply with exactly: KavachScan AI Online"}]}],
        failover_enabled=True,
    )
    if res["ok"]:
        return {
            "connected": True,
            "status_label": f"Connected ✅ ({res['model']})",
            "used_slot": f"Slot {res['slot_used']}",
            "response_preview": _extract_text(res["raw"])[:80],
        }
    return {
        "connected": False,
        "status_label": "Invalid Key / Quota Exhausted ❌",
        "detail": res.get("error", "Unknown error"),
    }
