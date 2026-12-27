import os
import tempfile
import time
import tomllib
from typing import Literal, Optional
from pydantic import BaseModel, Field
from google import genai
from google.genai import types
from forensics import run_full_image_forensics

FALLBACK_MODELS = [
    "gemini-3.5-flash-lite",
    "gemini-2.5-flash",
    "gemini-2.5-flash-lite",
]

MIME_NORMALIZATION = {
    "audio/x-m4a": "audio/mp4",
    "audio/m4a": "audio/mp4",
    "audio/x-wav": "audio/wav",
    "audio/wave": "audio/wav",
    "audio/mp3": "audio/mpeg",
    "audio/x-aac": "audio/aac",
    "audio/vnd.dlna.adts": "audio/aac",
    "audio/opus": "audio/ogg",
}

MIME_TO_EXT = {
    "audio/mpeg": ".mp3",
    "audio/wav": ".wav",
    "audio/mp4": ".m4a",
    "audio/aac": ".aac",
    "audio/ogg": ".ogg",
    "audio/flac": ".flac",
    "video/mp4": ".mp4",
    "video/webm": ".webm",
}

INLINE_BYTE_LIMIT = 15 * 1024 * 1024  # 15 MB


class ScamReport(BaseModel):
    risk_score: int = Field(
        ..., ge=0, le=100, description="Scam risk score from 0 (completely safe) to 100 (confirmed scam)."
    )
    verdict: Literal["Scam", "Suspicious", "Safe"] = Field(
        ..., description="Overall classification verdict."
    )
    scam_type: str = Field(
        ..., description="Category of scam (e.g., AI-Generated / Fake UPI Screenshot, Digital Arrest, KYC Phishing, or None)."
    )
    summary: str = Field(
        ..., description="A clear 2-sentence summary suitable for reading aloud as a voice alert."
    )
    red_flags: list[str] = Field(
        default_factory=list, description="Specific warning signs found in the content. Empty if safe."
    )
    next_steps: list[str] = Field(
        ..., description="3 short, actionable safety steps the user should take right now."
    )


def _load_api_key(api_key: Optional[str] = None) -> str:
    if api_key:
        return api_key
    with open(".streamlit/secrets.toml", "rb") as f:
        return tomllib.load(f)["GEMINI_API_KEY"]


def _normalize_mime(mime_type: Optional[str]) -> Optional[str]:
    if not mime_type:
        return None
    cleaned = mime_type.split(";")[0].strip().lower()
    return MIME_NORMALIZATION.get(cleaned, cleaned)


def _generate_with_fallback(client: genai.Client, contents: list, config: types.GenerateContentConfig):
    """Retry on transient 503/429 spikes and fall back to backup Gemini models automatically."""
    last_error = None
    transient_markers = ("503", "429", "UNAVAILABLE", "RESOURCE_EXHAUSTED", "OVERLOADED")

    for model_name in FALLBACK_MODELS:
        for attempt in range(2):
            try:
                return client.models.generate_content(
                    model=model_name,
                    contents=contents,
                    config=config,
                )
            except Exception as e:
                last_error = e
                err_str = str(e).upper()
                if any(marker in err_str for marker in transient_markers):
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise
    raise RuntimeError(f"All Gemini models are currently busy. Please retry in a few seconds. Last error: {last_error}")


def _upload_large_media(client: genai.Client, file_bytes: bytes, mime_type: str):
    """Upload >15 MB audio/video via Gemini Files API and wait until ACTIVE."""
    suffix = MIME_TO_EXT.get(mime_type, ".bin")
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(file_bytes)
            tmp_path = tmp.name

        uploaded = client.files.upload(file=tmp_path, config={"mime_type": mime_type})
        for _ in range(30):
            state_name = getattr(getattr(uploaded, "state", None), "name", "ACTIVE")
            if state_name == "ACTIVE":
                return uploaded
            if state_name == "FAILED":
                raise RuntimeError("Gemini failed to process this audio/video file.")
            time.sleep(1.5)
            uploaded = client.files.get(name=uploaded.name)
        return uploaded
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass


def analyze_content(
    text: Optional[str] = None,
    file_bytes: Optional[bytes] = None,
    mime_type: Optional[str] = None,
    language: str = "English (India)",
    api_key: Optional[str] = None,
    forensic_data: Optional[dict] = None,
    enable_heavy_ml: bool = False,
) -> ScamReport:
    """Analyze text, an image screenshot (10-layer forensic stack), or an audio/video recording."""
    if not text and not file_bytes:
        raise ValueError("Provide either text or a file (image/audio/video) to analyze.")

    client = genai.Client(api_key=_load_api_key(api_key))
    mime_type = _normalize_mime(mime_type)
    is_image = bool(file_bytes and mime_type and mime_type.startswith("image/"))
    is_av = bool(file_bytes and mime_type and (mime_type.startswith("audio/") or mime_type.startswith("video/")))

    if is_image and forensic_data is None:
        forensic_data = run_full_image_forensics(
            file_bytes, mime_type=mime_type, enable_heavy_ml=enable_heavy_ml
        )

    image_forensic_rules = """
    CRITICAL 10-LAYER SCREENSHOT & AI-RECEIPT FORENSICS RULES:
    - You are Layer 10 (Multimodal Vision & Indian UPI Domain Forensics). You receive Layers 1–9 telemetry plus Original, ELA, and Noise Residual maps.
    - CRUCIAL FORENSIC REALITY (READ CAREFULLY):
      * Full-image AI generators and fake-UPI generator apps create clean, uniform images from scratch. When forwarded via WhatsApp JPEG, EXIF, C2PA, ELA, FFT, and Noise Residual WILL ALL RETURN [PASS] or [INFO].
      * Therefore, NEVER let [PASS] in Layers 1–9 override Layer 10 visual/domain findings. Layers 1–9 catch Photoshop/splicing edits; YOU (Layer 10) must catch AI-generated and fake-app receipts through strict UI & domain verification.

    - MANDATORY UPI / PAYMENT RECEIPT AUTHENTICITY CHECKLIST:
      1. Authentic PSP Brand Check (CRITICAL): Every genuine Indian UPI receipt comes from a recognizable real app (Google Pay, PhonePe, Paytm, BHIM, Amazon Pay, CRED, FamPay, or a real bank app) with its exact authentic header, colors, icons, typography, and footer.
         - If the screenshot shows a generic, unbranded "Payment Successful" card (e.g., plain green checkmark, generic "Share Receipt" + "Done" buttons, and only "Powered by UPI" with NO real PSP app branding/layout) -> FLAG AS "Scam" (risk_score 80–95, scam_type "AI-Generated / Fake UPI Screenshot").
      2. Cross-App Contradiction Check: Verify that app branding, UPI handle (@okicici/@okhdfcbank/@oksbi for GPay vs @ybl/@ibl/@axl for PhonePe vs @paytm for Paytm), and Transaction ID syntax (PhonePe uses T... 22+ char IDs with PhonePe purple/dark layout; GPay uses CICAg... Google Transaction ID + 12-digit UPI ID with Google Pay branding) are consistent. Mismatched cross-app artifacts = strong forgery indicator.
      3. Synthetic / Dummy Placeholder Check: Flag textbook AI/demo placeholder details (e.g., "Rajesh Kumar", "Amit Sharma", "**** 4321", "**** 1234", overly neat dummy IDs) especially when paired with a generic or inconsistent UI.
      4. Tampering & Scam Content Check: Flag concrete [ALERT] layers (editing software EXIF, C2PA AI manifest, pHash match, localized ELA/noise patch), mismatched fonts/baselines, impossible status-bar vs. receipt timestamps, or phishing/collect-request/Digital Arrest text.

    - VERDICT CALIBRATION (Catch BOTH Edits & AI Fakes WITHOUT False-Flagging Real Receipts):
      * Mark "Scam" (risk_score 80–99) if: it is a generic/unbranded synthetic UPI receipt, has clear cross-app contradictions, shows visual editing/tampering, triggers concrete [ALERT] layers, or contains scam/phishing text.
      * Mark "Suspicious" (risk_score 45–75) if: the receipt is heavily cropped or has minor anomalies/warnings without definitive proof.
      * Mark "Safe" (risk_score 0–25, scam_type "None", red_flags []) ONLY if: you clearly recognize an authentic real Indian app UI (genuine Google Pay, PhonePe, Paytm, BHIM, or bank app layout), all fields/timestamps/IDs are internally consistent, and there are no tampering or scam indicators.
      * Remember: missing camera EXIF, missing UTR on a quick GPay confirmation screen, or uniform crisp text edges on PNG screenshots are NORMAL on genuine receipts.
    """ if is_image else ""

    av_calibration_rules = """
    CRITICAL AUDIO & VIDEO CALL CALIBRATION RULES (Prevent False Positives on Genuine Bank/KYC Calls):
    - Listen carefully to WHAT is being asked, NOT just keywords like "Bank", "Account", "KYC", or "Verification".
    - GENUINE / SAFE BANK & SERVICE CALLS -> ALWAYS MARK AS "Safe" (risk_score 0-25, scam_type "None", red_flags []):
      * A caller politely informing the user that their bank account needs KYC / e-KYC / re-KYC or verification and asking them to visit the physical bank branch in person (e.g., "बँकेत येऊन करून जावा", "visit your home branch with Aadhaar/PAN").
      * Routine bank, telecom, or delivery reminders that do NOT ask for any OTP, PIN, password, money, app installation, or clicking a link.
      * Normal personal, family, friend, college, or casual conversations, reels, music, or silent/unclear clips.
    - ONLY CLASSIFY AS "Scam" (risk_score 75-100) IF YOU HEAR EXPLICIT FRAUDULENT DEMANDS OR THREATS:
      * Asking to complete KYC over the phone/WhatsApp by sharing an OTP, UPI PIN, ATM PIN, CVV, card number, or banking password.
      * Asking the user to install screen-sharing / remote-access apps (AnyDesk, TeamViewer, QuickSupport) or unknown APK files, or click an unofficial link.
      * Threatening "Digital Arrest", fake CBI/Police/TRAI/Customs legal action, or immediate arrest unless money is transferred.
      * Pressuring urgent money transfers to a personal account/UPI ID for "verification", bail, customs clearance, lottery prize, or fake job fees.
    - Use "Suspicious" (risk_score 40-70) ONLY if the caller creates extreme urgency/panic about account blocking without explicitly asking for OTP/PIN/money yet.
    - KEY RULE: Asking someone to visit the physical bank branch for KYC is 100% LEGITIMATE and SAFE—never flag it as a scam.
    """ if is_av else ""

    system_instruction = f"""
    You are ScamShield AI, an objective and accurate Indian cyber-safety and digital forensics assistant.
    Distinguish GENUINE scams, Photoshop edits, and AI-generated fake receipts from SAFE everyday content.
    {image_forensic_rules}
    {av_calibration_rules}
    Output Rules:
    - Keep `verdict` strictly in English: "Scam", "Suspicious", or "Safe".
    - Write `scam_type`, `summary`, `red_flags`, and `next_steps` in {language}.
    - If Safe, set `scam_type` to "None" and keep `red_flags` empty (`[]`).
    - Include India's cybercrime helpline (1930 / cybercrime.gov.in) in `next_steps` when `verdict` is "Scam" or "Suspicious".
    """

    uploaded_remote_file = None
    contents = []
    try:
        if is_image and forensic_data:
            contents.append(
                "Perform Layer 10 Multimodal Vision & Indian UPI Domain Forensics using the automated 9-layer report and visual maps below.\n\n"
                f"Automated Pre-Scan Forensic Score: {forensic_data['forensic_score']}/100\n"
                f"Layers 1–9 Findings:\n{forensic_data['metadata_summary']}\n\n"
                "Image 1 = ORIGINAL screenshot. Image 2 = ELA Tamper Heatmap. Image 3 = Noise Residual Map."
            )
            contents.append(types.Part.from_bytes(data=file_bytes, mime_type=mime_type))
            contents.append(types.Part.from_bytes(data=forensic_data["ela_bytes"], mime_type="image/png"))
            contents.append(types.Part.from_bytes(data=forensic_data["noise_bytes"], mime_type="image/png"))
        elif is_av:
            contents.append(
                "Listen carefully to this audio/video recording. Mark Safe if it is a normal conversation, video, "
                "or a genuine bank/KYC reminder asking to visit the physical branch; only flag as Scam if explicit "
                "fraudulent demands (OTP/PIN/link/AnyDesk/money transfer) or threats are clearly heard."
            )
            if len(file_bytes) > INLINE_BYTE_LIMIT:
                uploaded_remote_file = _upload_large_media(client, file_bytes, mime_type)
                contents.append(uploaded_remote_file)
            else:
                contents.append(types.Part.from_bytes(data=file_bytes, mime_type=mime_type))
        else:
            contents.append(f"Analyze this content objectively—mark Safe if it is a normal message:\n\n{text}")

        config = types.GenerateContentConfig(
            system_instruction=system_instruction,
            response_mime_type="application/json",
            response_schema=ScamReport,
            temperature=0.1,
        )

        response = _generate_with_fallback(client, contents, config)
        return ScamReport.model_validate_json(response.text)
    finally:
        if uploaded_remote_file is not None:
            try:
                client.files.delete(name=uploaded_remote_file.name)
            except Exception:
                pass