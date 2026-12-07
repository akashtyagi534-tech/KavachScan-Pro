import base64
import io
import json
import struct
import httpx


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


def _build_local_hinglish_fallback(
    question: str,
    target_name: str,
    security_score: int,
    findings: list[dict],
    pitch_mode: bool = False,
) -> tuple[str, str]:
    """Deterministic warm Hinglish security answer when AI keys are absent or offline."""
    if pitch_mode:
        crit = sum(1 for f in findings if f.get("severity") == "Critical")
        high = sum(1 for f in findings if f.get("severity") == "High")
        est_inr = "₹15 Lakh – ₹1.2 Crore+" if (crit > 0 or high > 0) else "₹2 Lakh – ₹8 Lakh"
        est_usd = "$18,000 – $145,000+" if (crit > 0 or high > 0) else "$2,500 – $10,000"
        ans = (
            f"Namaste! '{target_name}' ka live security audit score {security_score}/100 aaya hai "
            f"({crit} Critical, {high} High risks). Business perspective se dekhein toh agar koi khula API endpoint ya leaked key "
            f"breach hoti hai, toh estimated financial & downtime impact {est_inr} ({est_usd}) tak ja sakta hai. "
            "India ke DPDP Act 2023 aur CERT-In guidelines ke hisaab se personal data leak report na karne ya protect na karne par heavy regulatory penalty lagti hai. "
            "Acchi baat yeh hai ki KavachScan ke 1-Click Fix Pack se hum aaj hi server JWT lock, security headers aur secret rotation karke aapka score 100/100 kar sakte hain."
        )
        code = (
            "# Priority Executive Remediation Checklist\n"
            "1. Rotate any exposed API keys / tokens immediately\n"
            "2. Enable Server-Side JWT + RBAC Middleware on /api/*\n"
            "3. Restrict CORS + Enable HSTS, CSP, X-Frame-Options\n"
            "4. Re-scan to unlock KavachScan Supreme 100/100 Verified Trust Seal"
        )
        return ans, code

    if not findings:
        ans = (
            f"Dekho bhai, '{target_name}' par abhi score {security_score}/100 aaya hai aur koi critical secret leak ya khula database nahi mila. "
            f"Tumhara sawaal tha: \"{question}\" — best practice yeh hai ki har 90 din mein API keys rotate karo, "
            "strict CORS allowlist rakho aur GitHub pre-commit secret blocker ON rakho."
        )
        code = (
            "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n"
            "add_header X-Content-Type-Options \"nosniff\" always;"
        )
        return ans, code

    top = findings[0]
    loc = top.get("exact_location", target_name)
    title_hi = top.get("title_hi") or top.get("title_en") or "Security Misconfiguration"
    risk_hi = top.get("attack_risk_hi") or top.get("attack_risk_en") or ""
    fix_code = top.get("remediation_code") or "# Enforce server-side JWT + RBAC middleware"

    q_lower = question.lower()
    if "duplicate" in q_lower or "clone" in q_lower or "admin" in q_lower:
        ans = (
            f"Dekho bhai, bahut sahi sawaal hai! '{target_name}' mein '{loc}' par '{title_hi}' mila hai. "
            "Agar backend APIs par server-side JWT + Master Admin role verify nahi hai aur CORS wildcard (*) khula hai, "
            "toh koi bhi external UI aapke public API URLs se connect hone ka risk bana sakta hai. "
            "Isliye sirf frontend chhupana kaafi nahi hai — neeche diya server-side JWT + RBAC lock code backend par lagao, turant 401/403 block ho jayega!"
        )
    elif "payment" in q_lower or "wallet" in q_lower or "razorpay" in q_lower or "stripe" in q_lower:
        ans = (
            f"Bhai dhyan do: Payment aur wallet APIs mein kabhi client-side price ya amount par bharosa mat karo. "
            f"'{target_name}' ke '{loc}' mein '{title_hi}' mila hai. Hamesha server par database se price fetch karo, "
            "Razorpay/Stripe webhook ka HMAC-SHA256 signature verify karo, aur idempotency key lagao."
        )
    else:
        ans = (
            f"Dekho bhai, '{target_name}' (Score: {security_score}/100) mein sabse pehle '{loc}' par '{title_hi}' khuli mili hai. "
            f"{risk_hi} Neeche ready-to-paste fix code diya hai — isko lagakar Re-Test chalao."
        )
    return ans, str(fix_code)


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
    user_prompt = (
        f"Target: {target_name} ({target_type}) | Security Score: {security_score}/100\n"
        f"User Question: {question}\n"
        f"Summary Findings ({len(findings)}): {json.dumps(findings[:10], ensure_ascii=False)}\n"
        f"X-Ray Context: {json.dumps(xray_modules, ensure_ascii=False)[:1800]}\n\n"
        "Respond in JSON with exact keys: "
        '{"answer_hinglish": "<warm peer-style Hinglish answer>", "code_snippet": "<clean defensive fix code>"}'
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
