import html
from io import BytesIO
import streamlit as st
import streamlit.components.v1 as components
from gtts import gTTS
from analyzer import analyze_content, ScamReport
from forensics import run_full_image_forensics, save_scam_phash

st.set_page_config(
    page_title="ScamShield AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- Session State Initialization ---
defaults = {
    "total_scans": 0,
    "scams_detected": 0,
    "text_input": "",
    "active_mode": "text",  # "text" | "image" | "audio"
    "last_report": None,
    "last_verdict": None,
    "last_language": "English (India)",
    "last_audio_bytes": None,
    "last_original_img": None,
    "last_forensic_data": None,
    "phash_saved": False,
}
for k, v in defaults.items():
    if k not in st.session_state:
        st.session_state[k] = v

is_scam_alert = st.session_state.last_verdict == "Scam"

# Pan-India Language Support (gTTS codes; None = text report only)
LANG_CODES = {
    "English (India)": "en",
    "Hindi (हिन्दी)": "hi",
    "Marathi (मराठी)": "mr",
    "Bengali (বাংলা)": "bn",
    "Tamil (தமிழ்)": "ta",
    "Telugu (తెలుగు)": "te",
    "Gujarati (ગુજરાતી)": "gu",
    "Kannada (ಕನ್ನಡ)": "kn",
    "Malayalam (മലയാളം)": "ml",
    "Punjabi (ਪੰਜਾਬੀ)": "pa",
    "Urdu (اردو)": "ur",
    "Nepali (नेपाली)": "ne",
    "Odia (ଓଡ଼ିଆ)": None,
    "Assamese (অসমীয়া)": None,
}

DEMO_PRESETS = {
    "🚨 Digital Arrest": (
        "This is Inspector Rajesh Verma from Mumbai Cyber Crime / CBI. "
        "Your Aadhaar is linked to a FedEx parcel containing illegal drugs. "
        "Stay on Skype video call under Digital Arrest and transfer ₹50,000 for verification or face immediate arrest."
    ),
    "🏦 KYC Phishing": (
        "URGENT: Your SBI YONO account will be blocked today due to pending PAN KYC. "
        "Click immediately to update: http://sbi-kyc-verify-now.xyz/login"
    ),
    "✅ Safe Bank Alert": (
        "HDFC Bank: Rs. 450.00 debited from a/c **4821 on 27-12-26 to Zomato via UPI. "
        "If not done by you, call 18002586161 to report."
    ),
}


def set_mode(mode: str):
    st.session_state.active_mode = mode


def set_demo_text(sample: str):
    st.session_state.text_input = sample


def reset_alert():
    st.session_state.last_report = None
    st.session_state.last_verdict = None
    st.session_state.last_audio_bytes = None
    st.session_state.last_original_img = None
    st.session_state.last_forensic_data = None
    st.session_state.phash_saved = False


def mount_constellation_background(scam_mode: bool):
    """Mount the interactive Constellation Grid canvas (Cyan default, Crimson on Scam)."""
    bg_color = "#140306" if scam_mode else "#030407"
    node_color = "254, 202, 202" if scam_mode else "255, 255, 255"
    accent_color = "239, 68, 68" if scam_mode else "56, 189, 248"

    js_template = """
        <script>
        (function () {
            const parentWin = window.parent;
            const parentDoc = parentWin.document;

            if (typeof parentWin.__scamshieldConstellationCleanup === "function") {
                parentWin.__scamshieldConstellationCleanup();
            }
            const existing = parentDoc.getElementById("scamshield-constellation");
            if (existing) existing.remove();

            const canvas = parentDoc.createElement("canvas");
            canvas.id = "scamshield-constellation";
            canvas.style.position = "fixed";
            canvas.style.inset = "0";
            canvas.style.width = "100vw";
            canvas.style.height = "100vh";
            canvas.style.zIndex = "0";
            canvas.style.pointerEvents = "none";
            canvas.style.display = "block";
            parentDoc.body.style.backgroundColor = "__BG_COLOR__";
            parentDoc.body.prepend(canvas);

            const ctx = canvas.getContext("2d", { alpha: false });
            if (!ctx) return;

            let animationFrameId = null;
            let width = 0;
            let height = 0;
            let nodes = [];

            const mouse = {
                x: -1000,
                y: -1000,
                prevX: -1000,
                prevY: -1000,
                vx: 0,
                vy: 0,
                radius: 220,
            };

            const initNodes = () => {
                nodes = [];
                const spacing = 55;
                const cols = Math.ceil(width / spacing) + 1;
                const rows = Math.ceil(height / spacing) + 1;

                for (let i = 0; i < cols; i++) {
                    for (let j = 0; j < rows; j++) {
                        const x = i * spacing;
                        const y = j * spacing;
                        nodes.push({
                            x,
                            y,
                            vx: 0,
                            vy: 0,
                            baseX: x,
                            baseY: y,
                            radius: Math.random() * 1.2 + 1.2,
                            label: `${(i * 7).toString(16).toUpperCase()}:${(j * 11).toString(16).toUpperCase()}`,
                            pulse: Math.random() * Math.PI * 2,
                        });
                    }
                }
            };

            const handleResize = () => {
                const dpr = Math.min(parentWin.devicePixelRatio || 1, 2);
                width = parentWin.innerWidth;
                height = parentWin.innerHeight;
                canvas.width = width * dpr;
                canvas.height = height * dpr;
                canvas.style.width = `${width}px`;
                canvas.style.height = `${height}px`;
                ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
                initNodes();
            };

            const handleMouseMove = (e) => {
                mouse.x = e.clientX;
                mouse.y = e.clientY;
            };

            const handleMouseLeave = () => {
                mouse.x = -1000;
                mouse.y = -1000;
            };

            handleResize();
            parentWin.addEventListener("resize", handleResize);
            parentWin.addEventListener("mousemove", handleMouseMove);
            parentDoc.documentElement.addEventListener("mouseleave", handleMouseLeave);

            let lastTime = performance.now();

            const render = (now) => {
                const dt = Math.min((now - lastTime) / 1000, 0.05);
                lastTime = now;

                mouse.vx = (mouse.x - mouse.prevX) / (dt * 1000 || 1);
                mouse.vy = (mouse.y - mouse.prevY) / (dt * 1000 || 1);
                mouse.prevX = mouse.x;
                mouse.prevY = mouse.y;

                const speed = Math.sqrt(mouse.vx * mouse.vx + mouse.vy * mouse.vy);

                const bgColor = "__BG_COLOR__";
                const nodeColor = "__NODE_COLOR__";
                const accentColor = "__ACCENT_COLOR__";

                ctx.fillStyle = bgColor;
                ctx.fillRect(0, 0, width, height);

                const SPRING_K = 18;
                const DAMPING = 0.82;

                for (let i = 0; i < nodes.length; i++) {
                    const n = nodes[i];
                    n.pulse += dt * 3;

                    const dx = mouse.x - n.x;
                    const dy = mouse.y - n.y;
                    const dist = Math.sqrt(dx * dx + dy * dy);

                    if (dist < mouse.radius && dist > 0) {
                        const power = 1 - dist / mouse.radius;
                        const force = power * (1500 + speed * 150);
                        const angle = Math.atan2(dy, dx);
                        n.vx -= Math.cos(angle) * force * dt;
                        n.vy -= Math.sin(angle) * force * dt;
                    }

                    const homeDx = n.baseX - n.x;
                    const homeDy = n.baseY - n.y;

                    n.vx += homeDx * SPRING_K * dt;
                    n.vy += homeDy * SPRING_K * dt;

                    n.vx *= DAMPING;
                    n.vy *= DAMPING;

                    n.x += n.vx * dt * 60;
                    n.y += n.vy * dt * 60;
                }

                const MAX_CONN_DIST = 75;
                const MAX_CONN_DIST_SQ = MAX_CONN_DIST * MAX_CONN_DIST;

                for (let i = 0; i < nodes.length; i++) {
                    const n = nodes[i];
                    for (let j = i + 1; j < nodes.length; j++) {
                        const n2 = nodes[j];
                        const ndx = n.x - n2.x;
                        const ndy = n.y - n2.y;
                        const distSq = ndx * ndx + ndy * ndy;

                        if (distSq < MAX_CONN_DIST_SQ) {
                            const nDist = Math.sqrt(distSq);
                            const alpha = (1 - nDist / MAX_CONN_DIST) * 0.2;
                            ctx.strokeStyle = `rgba(${nodeColor}, ${alpha})`;
                            ctx.lineWidth = 0.7;
                            ctx.beginPath();
                            ctx.moveTo(n.x, n.y);
                            ctx.lineTo(n2.x, n2.y);
                            ctx.stroke();
                        }
                    }
                }

                for (let i = 0; i < nodes.length; i++) {
                    const n = nodes[i];
                    const dx = mouse.x - n.x;
                    const dy = mouse.y - n.y;
                    const dist = Math.sqrt(dx * dx + dy * dy);
                    const isNear = dist < mouse.radius;

                    const baseAlpha = isNear ? 0.95 : 0.25 + Math.sin(n.pulse) * 0.1;
                    ctx.fillStyle = isNear
                        ? `rgba(${accentColor}, ${baseAlpha})`
                        : `rgba(${nodeColor}, ${baseAlpha})`;

                    const currentRadius = isNear
                        ? n.radius * 2.2
                        : n.radius + Math.sin(n.pulse) * 0.3;

                    ctx.beginPath();
                    ctx.arc(n.x, n.y, Math.max(0.5, currentRadius), 0, Math.PI * 2);
                    ctx.fill();

                    if (dist < 90) {
                        const pulseRing = ((n.pulse * 20) % 30) + 4;
                        const ringAlpha = (1 - pulseRing / 34) * 0.45;

                        ctx.strokeStyle = `rgba(${accentColor}, ${ringAlpha})`;
                        ctx.lineWidth = 1;
                        ctx.beginPath();
                        ctx.arc(n.x, n.y, pulseRing, 0, Math.PI * 2);
                        ctx.stroke();

                        ctx.font = "8px ui-monospace, SFMono-Regular, Consolas, monospace";
                        ctx.fillStyle = `rgba(${accentColor}, 0.9)`;
                        ctx.fillText(n.label, n.x + 10, n.y - 10);
                    }
                }

                animationFrameId = parentWin.requestAnimationFrame(render);
            };

            animationFrameId = parentWin.requestAnimationFrame(render);

            parentWin.__scamshieldConstellationCleanup = () => {
                if (animationFrameId) parentWin.cancelAnimationFrame(animationFrameId);
                parentWin.removeEventListener("resize", handleResize);
                parentWin.removeEventListener("mousemove", handleMouseMove);
                parentDoc.documentElement.removeEventListener("mouseleave", handleMouseLeave);
                canvas.remove();
            };
        })();
        </script>
    """

    final_js = (
        js_template.replace("__BG_COLOR__", bg_color)
        .replace("__NODE_COLOR__", node_color)
        .replace("__ACCENT_COLOR__", accent_color)
    )
    components.html(final_js, height=0, width=0)


mount_constellation_background(is_scam_alert)

# --- Dynamic Theme Variables (Default Cyber-Cyan vs Red Alert) ---
if is_scam_alert:
    sidebar_bg = "rgba(32, 6, 10, 0.84)"
    sidebar_border = "rgba(239, 68, 68, 0.45)"
    card_bg = "rgba(38, 8, 12, 0.72)"
    card_border = "rgba(248, 113, 113, 0.35)"
    card_heading_color = "#fca5a5"
    badge_bg = "rgba(239, 68, 68, 0.24)"
    badge_border = "rgba(248, 113, 113, 0.65)"
    badge_color = "#fecaca"
    title_gradient = "linear-gradient(90deg, #ffffff 0%, #f87171 100%)"
    btn_gradient = "linear-gradient(90deg, #dc2626 0%, #ef4444 100%)"
    btn_shadow = "rgba(239, 68, 68, 0.48)"
else:
    sidebar_bg = "rgba(8, 12, 24, 0.78)"
    sidebar_border = "rgba(56, 189, 248, 0.16)"
    card_bg = "rgba(10, 15, 30, 0.68)"
    card_border = "rgba(255, 255, 255, 0.12)"
    card_heading_color = "#7dd3fc"
    badge_bg = "rgba(56, 189, 248, 0.16)"
    badge_border = "rgba(56, 189, 248, 0.4)"
    badge_color = "#7dd3fc"
    title_gradient = "linear-gradient(90deg, #ffffff 0%, #38bdf8 100%)"
    btn_gradient = "linear-gradient(90deg, #2563eb 0%, #0ea5e9 100%)"
    btn_shadow = "rgba(14, 165, 233, 0.35)"

css_template = """
    <style>
    .stApp,
    [data-testid="stAppViewContainer"],
    [data-testid="stHeader"] {
        background: transparent !important;
        color: #f1f5f9;
    }

    [data-testid="stAppViewContainer"] {
        position: relative;
        z-index: 1;
    }

    iframe[height="0"] {
        display: none;
    }

    [data-testid="stSidebar"] {
        background: __SIDEBAR_BG__ !important;
        backdrop-filter: blur(18px);
        -webkit-backdrop-filter: blur(18px);
        border-right: 1px solid __SIDEBAR_BORDER__;
        z-index: 2;
        transition: background 0.4s ease, border-color 0.4s ease;
    }

    .glass-card {
        background: __CARD_BG__;
        backdrop-filter: blur(16px);
        -webkit-backdrop-filter: blur(16px);
        border: 1px solid __CARD_BORDER__;
        border-radius: 18px;
        padding: 20px 24px;
        margin-bottom: 16px;
        box-shadow: 0 8px 32px rgba(0, 0, 0, 0.45);
        transition: all 0.35s ease;
    }

    .verdict-scam {
        background: linear-gradient(135deg, rgba(239, 68, 68, 0.34), rgba(127, 29, 29, 0.45));
        border: 1px solid rgba(248, 113, 113, 0.75);
        box-shadow: 0 0 34px rgba(239, 68, 68, 0.35);
    }
    .verdict-suspicious {
        background: linear-gradient(135deg, rgba(245, 158, 11, 0.28), rgba(120, 53, 15, 0.35));
        border: 1px solid rgba(251, 191, 36, 0.6);
        box-shadow: 0 0 28px rgba(245, 158, 11, 0.22);
    }
    .verdict-safe {
        background: linear-gradient(135deg, rgba(16, 185, 129, 0.28), rgba(6, 78, 59, 0.35));
        border: 1px solid rgba(52, 211, 153, 0.6);
        box-shadow: 0 0 28px rgba(16, 185, 129, 0.22);
    }

    .verdict-title {
        font-size: 1.55rem;
        font-weight: 700;
        margin: 0;
        letter-spacing: 0.3px;
    }
    .verdict-sub {
        font-size: 0.98rem;
        color: #cbd5e1;
        margin-top: 6px;
    }
    .fintech-note {
        font-size: 0.88rem;
        color: #a7f3d0;
        margin-top: 8px;
        opacity: 0.92;
    }

    .score-number {
        font-size: 3rem;
        font-weight: 800;
        line-height: 1.1;
        margin: 8px 0;
    }

    .card-heading {
        font-size: 1.05rem;
        font-weight: 600;
        color: __CARD_HEADING_COLOR__;
        text-transform: uppercase;
        letter-spacing: 0.8px;
        margin-bottom: 12px;
    }

    .glass-list {
        margin: 0;
        padding-left: 18px;
        line-height: 1.65;
        color: #e2e8f0;
    }
    .glass-list li {
        margin-bottom: 8px;
    }

    .hero-badge {
        display: inline-block;
        padding: 4px 12px;
        border-radius: 999px;
        background: __BADGE_BG__;
        border: 1px solid __BADGE_BORDER__;
        color: __BADGE_COLOR__;
        font-size: 0.82rem;
        font-weight: 600;
        letter-spacing: 0.6px;
        margin-bottom: 8px;
    }
    .hero-title {
        font-size: 2.5rem;
        font-weight: 800;
        background: __TITLE_GRADIENT__;
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin: 0;
    }
    .hero-subtitle {
        color: #cbd5e1;
        font-size: 1.05rem;
        margin-top: 6px;
        margin-bottom: 20px;
    }

    div.stButton > button[kind="primary"] {
        background: __BTN_GRADIENT__;
        border: none;
        border-radius: 12px;
        font-weight: 600;
        padding: 0.55rem 1.4rem;
        box-shadow: 0 4px 18px __BTN_SHADOW__;
    }
    div.stButton > button[kind="secondary"] {
        background: __CARD_BG__;
        border: 1px solid __CARD_BORDER__;
        border-radius: 12px;
        color: #f1f5f9;
        font-weight: 500;
    }

    /* --- Custom Animated ScamShield SVG Logo --- */
    .hero-brand-row {
        display: flex;
        align-items: center;
        gap: 20px;
        margin: 6px 0 18px 0;
    }
    .ss-shield-wrap {
        position: relative;
        width: 78px;
        height: 92px;
        flex-shrink: 0;
        filter: drop-shadow(0 0 18px rgba(59, 130, 246, .45));
    }
    .ss-shield {
        width: 100%;
        height: 100%;
        overflow: visible;
        transform-origin: 110px 130px;
        animation: ssShieldLife 4.5s ease-in-out infinite;
    }
    @keyframes ssShieldLife {
        0% { transform: scale(1) rotate(0deg); opacity: 1; }
        30% { transform: scale(1.06) rotate(2deg); opacity: 1; }
        45% { transform: scale(0.05) rotate(200deg); opacity: 0; }
        55% { transform: scale(0.05) rotate(200deg); opacity: 0; }
        70% { transform: scale(1.12) rotate(-8deg); opacity: 1; }
        85% { transform: scale(0.97) rotate(1deg); opacity: 1; }
        100% { transform: scale(1) rotate(0deg); opacity: 1; }
    }
    .ss-shield-bg {
        fill: url(#shieldGrad);
        stroke: url(#shieldStroke);
        stroke-width: 2;
        animation: ssShieldPulse 3.6s ease-in-out infinite;
    }
    @keyframes ssShieldPulse {
        0%, 100% { filter: drop-shadow(0 0 10px rgba(59, 130, 246, .35)); }
        50% { filter: drop-shadow(0 0 22px rgba(34, 211, 238, .6)); }
    }
    .ss-shield-inner {
        fill: none;
        stroke: rgba(255, 255, 255, .08);
        stroke-width: 1;
    }
    .ss-scan {
        transform-origin: 110px 130px;
        animation: ssScan 4s ease-in-out infinite;
    }
    @keyframes ssScan {
        0%, 100% { transform: rotate(-35deg); }
        50% { transform: rotate(35deg); }
    }
    .ss-scan line {
        stroke: url(#scanGrad);
        stroke-width: 2;
        stroke-linecap: round;
        opacity: .85;
    }
    .ss-circuit path {
        fill: none;
        stroke: #22d3ee;
        stroke-width: 1.4;
        stroke-dasharray: 200;
        stroke-dashoffset: 200;
        animation: ssCircuitDraw 3s ease-out infinite;
    }
    @keyframes ssCircuitDraw {
        0% { stroke-dashoffset: 200; }
        40% { stroke-dashoffset: 0; }
        70% { stroke-dashoffset: 0; }
        100% { stroke-dashoffset: 200; }
    }
    .ss-circuit .ss-node {
        fill: #22d3ee;
        animation: ssNodeBlink 2s ease-in-out infinite;
    }
    @keyframes ssNodeBlink {
        0%, 100% { opacity: .4; }
        50% { opacity: 1; }
    }
    .ss-aura {
        position: absolute;
        inset: -14px;
        border-radius: 50%;
        border: 1px solid rgba(59, 130, 246, .28);
        animation: ssAura 3s ease-out infinite;
        pointer-events: none;
    }
    .ss-aura:nth-child(2) { animation-delay: 1s; }
    .ss-aura:nth-child(3) { animation-delay: 2s; }
    @keyframes ssAura {
        0% { transform: scale(.6); opacity: .7; }
        100% { transform: scale(1.45); opacity: 0; }
    }
    .ss-box {
        fill: none;
        stroke: url(#shieldStroke);
        stroke-width: 3;
        rx: 6;
        ry: 6;
        stroke-dasharray: 260;
        stroke-dashoffset: 260;
        animation: ssBoxDraw 2s ease-in-out infinite;
    }
    @keyframes ssBoxDraw {
        0% { stroke-dashoffset: 260; }
        40% { stroke-dashoffset: 0; }
        70% { stroke-dashoffset: 0; }
        100% { stroke-dashoffset: 260; }
    }
    .ss-check {
        stroke: #ffffff;
        stroke-width: 5;
        stroke-linecap: round;
        stroke-linejoin: round;
        fill: none;
        stroke-dasharray: 100;
        stroke-dashoffset: 100;
        animation: ssCheckDraw 1.6s ease-out 1.0s infinite;
    }
    @keyframes ssCheckDraw {
        0% { stroke-dashoffset: 100; }
        40% { stroke-dashoffset: 0; }
        70% { stroke-dashoffset: 0; }
        100% { stroke-dashoffset: 100; }
    }
    </style>
"""

final_css = (
    css_template.replace("__SIDEBAR_BG__", sidebar_bg)
    .replace("__SIDEBAR_BORDER__", sidebar_border)
    .replace("__CARD_BG__", card_bg)
    .replace("__CARD_BORDER__", card_border)
    .replace("__CARD_HEADING_COLOR__", card_heading_color)
    .replace("__BADGE_BG__", badge_bg)
    .replace("__BADGE_BORDER__", badge_border)
    .replace("__BADGE_COLOR__", badge_color)
    .replace("__TITLE_GRADIENT__", title_gradient)
    .replace("__BTN_GRADIENT__", btn_gradient)
    .replace("__BTN_SHADOW__", btn_shadow)
)
st.markdown(final_css, unsafe_allow_html=True)


def generate_voice_alert(text: str, language: str) -> bytes | None:
    """Convert the summary text into an in-memory MP3 audio alert."""
    lang_code = LANG_CODES.get(language)
    if not lang_code:
        return None
    try:
        tld = "co.in" if lang_code == "en" else "com"
        tts = gTTS(text=text, lang=lang_code, tld=tld, slow=False)
        audio_buffer = BytesIO()
        tts.write_to_fp(audio_buffer)
        audio_buffer.seek(0)
        return audio_buffer.read()
    except Exception:
        return None


def render_report(
    report: ScamReport,
    language: str,
    voice_enabled: bool,
    audio_bytes: bytes | None,
    original_img: bytes | None = None,
    forensic_data: dict | None = None,
):
    """Display the ScamReport inside Spatial Glassmorphism cards + 10-Layer Forensic Lab."""
    st.markdown("<br>", unsafe_allow_html=True)

    is_image_scan = bool(original_img and forensic_data)

    if report.verdict == "Scam":
        v_class, icon, label, score_color = "verdict-scam", "🚨", "SCAM DETECTED", "#f87171"
    elif report.verdict == "Suspicious":
        v_class, icon, label, score_color = "verdict-suspicious", "⚠️", "SUSPICIOUS ACTIVITY", "#fbbf24"
    else:
        v_class, icon, score_color = "verdict-safe", "✅", "#34d399"
        label = "NO TAMPERING DETECTED" if is_image_scan else "LOOKS SAFE"

    safe_type = html.escape(report.scam_type)
    safe_summary = html.escape(report.summary)
    fintech_banner = (
        '<div class="fintech-note">ℹ️ Visual &amp; forensic checks passed. Always verify actual money credit in your own UPI app or bank statement before releasing goods.</div>'
        if (is_image_scan and report.verdict == "Safe")
        else ""
    )

    st.markdown(
        f"""
        <div class="glass-card {v_class}">
            <div class="verdict-title">{icon} {label}</div>
            <div class="verdict-sub">Classification: <strong>{safe_type}</strong></div>
            {fintech_banner}
        </div>
        """,
        unsafe_allow_html=True,
    )

    col1, col2 = st.columns([1, 2])
    with col1:
        st.markdown(
            f"""
            <div class="glass-card" style="text-align: center;">
                <div class="card-heading">Threat Risk Score</div>
                <div class="score-number" style="color: {score_color};">{report.risk_score}<span style="font-size: 1.2rem; color: #94a3b8;">/100</span></div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.progress(report.risk_score / 100)

    with col2:
        st.markdown(
            f"""
            <div class="glass-card">
                <div class="card-heading">AI Threat Summary ({html.escape(language)})</div>
                <p style="font-size: 1.03rem; line-height: 1.65; margin: 0; color: #f1f5f9;">{safe_summary}</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if voice_enabled:
            if LANG_CODES.get(language) is None:
                st.caption(f"ℹ️ Voice alert is not available for {language} (text report only).")
            elif audio_bytes:
                st.caption(f"🔊 Voice Alert ({language})")
                st.audio(audio_bytes, format="audio/mp3")
            else:
                st.caption("⚠️ Voice alert unavailable right now.")

    c1, c2 = st.columns(2)
    with c1:
        if report.red_flags:
            flags_html = "".join(f"<li>{html.escape(f)}</li>" for f in report.red_flags)
        else:
            flags_html = "<li>No scam indicators detected.</li>"
        st.markdown(
            f"""
            <div class="glass-card">
                <div class="card-heading">🚩 Red Flags Identified</div>
                <ul class="glass-list">{flags_html}</ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with c2:
        steps_html = "".join(f"<li>{html.escape(s)}</li>" for s in report.next_steps)
        st.markdown(
            f"""
            <div class="glass-card">
                <div class="card-heading">🛡️ Recommended Next Steps</div>
                <ol class="glass-list">{steps_html}</ol>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # --- 10-Layer Visual Forensics Lab (Shown for Image/Screenshot Scans) ---
    if is_image_scan:
        status_badges = {
            "ALERT": "🚨",
            "WARN": "⚠️",
            "PASS": "✅",
            "INFO": "ℹ️",
            "SKIPPED": "⏭️",
        }
        layer_items = []
        for item in forensic_data.get("layers", []):
            emoji = status_badges.get(item["status"], "•")
            layer_items.append(
                f"<li><strong>{emoji} {html.escape(item['layer'])}</strong> "
                f"[{html.escape(item['status'])}]: {html.escape(item['detail'])}</li>"
            )
        layer_items.append(
            f"<li><strong>🧠 10. Multimodal Vision &amp; UPI Domain Forensics</strong> "
            f"[{html.escape(report.verdict.upper())}]: Risk Score {report.risk_score}/100</li>"
        )

        st.markdown(
            f"""
            <div class="glass-card">
                <div class="card-heading">🔬 10-Layer Screenshot Forensics Lab (Pre-Scan Score: {forensic_data.get('forensic_score', 0)}/100)</div>
                <ul class="glass-list">{''.join(layer_items)}</ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

        f1, f2, f3 = st.columns(3)
        with f1:
            st.image(original_img, caption="1. Original Uploaded Screenshot", width="stretch")
        with f2:
            st.image(
                forensic_data["ela_bytes"],
                caption="2. ELA Tamper Heatmap (Layer 3)",
                width="stretch",
            )
        with f3:
            st.image(
                forensic_data["noise_bytes"],
                caption="3. High-Pass Noise Residual Map (Layer 5)",
                width="stretch",
            )

        phash_hex = forensic_data.get("phash")
        if phash_hex:
            st.markdown("<br>", unsafe_allow_html=True)
            if st.session_state.phash_saved:
                st.success(f"Saved fingerprint `{phash_hex}` to local scam template registry (`scam_hashes.json`).")
            else:
                if st.button("🏴 Save to Scam Template DB (pHash)", key="save_phash_btn"):
                    label = report.scam_type if report.scam_type != "None" else "Reported Fake Screenshot"
                    save_scam_phash(phash_hex, label)
                    st.session_state.phash_saved = True
                    st.rerun()


def run_analysis(
    text=None,
    file_bytes=None,
    mime_type=None,
    language="English (India)",
    voice_enabled=True,
    enable_heavy_ml=False,
):
    """Call forensics.py + analyzer.py and rerun for instant theme update."""
    with st.spinner("Running 10-Layer Forensic Scan with ScamShield AI..."):
        try:
            forensic_data = None
            original_img = None
            if file_bytes and mime_type and mime_type.startswith("image/"):
                forensic_data = run_full_image_forensics(
                    file_bytes,
                    mime_type=mime_type,
                    enable_heavy_ml=enable_heavy_ml,
                )
                original_img = file_bytes

            report = analyze_content(
                text=text,
                file_bytes=file_bytes,
                mime_type=mime_type,
                language=language,
                api_key=st.secrets["GEMINI_API_KEY"],
                forensic_data=forensic_data,
                enable_heavy_ml=enable_heavy_ml,
            )
            st.session_state.total_scans += 1
            if report.verdict in ("Scam", "Suspicious"):
                st.session_state.scams_detected += 1

            audio_bytes = None
            if voice_enabled and LANG_CODES.get(language) is not None:
                audio_bytes = generate_voice_alert(report.summary, language)

            st.session_state.last_report = report
            st.session_state.last_verdict = report.verdict
            st.session_state.last_language = language
            st.session_state.last_audio_bytes = audio_bytes
            st.session_state.last_original_img = original_img
            st.session_state.last_forensic_data = forensic_data
            st.session_state.phash_saved = False
            st.rerun()
        except Exception as e:
            st.error(f"Analysis failed: {e}")


# --- Sidebar ---
with st.sidebar:
    st.markdown("## 🛡️ ScamShield AI")
    st.caption("Multimodal Pan-India Cyber-Fraud Detector")
    st.divider()

    language = st.selectbox(
        "🌐 Output & Voice Language",
        options=list(LANG_CODES.keys()),
        index=0,
    )
    voice_enabled = st.toggle("🔊 Enable Voice Alert", value=True)
    enable_heavy_ml = st.toggle(
        "🧠 Deep ML Forensics (OCR + SwinV2)",
        value=False,
        help="Enables Layer 7 (EasyOCR) & Layer 9 (SwinV2 AI Detector). Requires easyocr, transformers, and torch.",
    )

    st.divider()
    st.subheader("📊 Session Threat Monitor")
    m1, m2 = st.columns(2)
    m1.metric("Total Scans", st.session_state.total_scans)
    m2.metric("Threats Caught", st.session_state.scams_detected)

    if is_scam_alert:
        st.divider()
        st.button("🔄 Reset Red Alert Theme", on_click=reset_alert, width="stretch")

    st.divider()
    st.caption("🇮🇳 National Cyber Crime Helpline: **1930**\nPortal: **cybercrime.gov.in**")


# --- Main Hero Header (with Custom Animated SVG Logo) ---
badge_text = "🚨 RED ALERT ACTIVE • SCAM DETECTED" if is_scam_alert else "GEMINI 10-LAYER CYBER FORENSICS • PAN-INDIA"
st.markdown(
    f"""
    <div class="hero-badge">{badge_text}</div>
    <div class="hero-brand-row">
        <div class="ss-shield-wrap">
            <div class="ss-aura"></div><div class="ss-aura"></div><div class="ss-aura"></div>
            <svg class="ss-shield" viewBox="0 0 220 260" xmlns="http://www.w3.org/2000/svg">
                <defs>
                    <linearGradient id="shieldGrad" x1="0%" y1="0%" x2="0%" y2="100%">
                        <stop offset="0%" stop-color="#1a2a55"/>
                        <stop offset="50%" stop-color="#0d1a3a"/>
                        <stop offset="100%" stop-color="#060d22"/>
                    </linearGradient>
                    <linearGradient id="shieldStroke" x1="0%" y1="0%" x2="100%" y2="100%">
                        <stop offset="0%" stop-color="#3b82f6"/>
                        <stop offset="50%" stop-color="#22d3ee"/>
                        <stop offset="100%" stop-color="#a78bfa"/>
                    </linearGradient>
                    <linearGradient id="scanGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                        <stop offset="0%" stop-color="transparent"/>
                        <stop offset="50%" stop-color="#22d3ee"/>
                        <stop offset="100%" stop-color="transparent"/>
                    </linearGradient>
                    <radialGradient id="coreGlow" cx="50%" cy="50%" r="50%">
                        <stop offset="0%" stop-color="#22d3ee" stop-opacity=".9"/>
                        <stop offset="100%" stop-color="#3b82f6" stop-opacity="0"/>
                    </radialGradient>
                </defs>
                <path class="ss-shield-bg" d="M110 12 L200 48 L200 138 Q200 210 110 248 Q20 210 20 138 L20 48 Z"/>
                <path class="ss-shield-inner" d="M110 26 L186 58 L186 134 Q186 196 110 230 Q34 196 34 134 L34 58 Z"/>
                <g class="ss-circuit">
                    <path d="M60 80 L95 80 L95 105 L130 105" style="animation-delay:.2s"/>
                    <path d="M60 115 L85 115 L85 140 L150 140" style="animation-delay:.5s"/>
                    <path d="M70 170 L105 170 L105 145 L140 145" style="animation-delay:.8s"/>
                    <circle class="ss-node" cx="60" cy="80" r="2.5"/>
                    <circle class="ss-node" cx="95" cy="80" r="2.5"/>
                    <circle class="ss-node" cx="95" cy="105" r="2.5"/>
                    <circle class="ss-node" cx="130" cy="105" r="2.5"/>
                    <circle class="ss-node" cx="60" cy="115" r="2.5"/>
                    <circle class="ss-node" cx="85" cy="115" r="2.5"/>
                    <circle class="ss-node" cx="85" cy="140" r="2.5"/>
                    <circle class="ss-node" cx="150" cy="140" r="2.5"/>
                    <circle class="ss-node" cx="70" cy="170" r="2.5"/>
                    <circle class="ss-node" cx="105" cy="170" r="2.5"/>
                    <circle class="ss-node" cx="105" cy="145" r="2.5"/>
                    <circle class="ss-node" cx="140" cy="145" r="2.5"/>
                </g>
                <g class="ss-scan">
                    <line x1="110" y1="130" x2="110" y2="40"/>
                </g>
                <circle cx="110" cy="130" r="34" fill="url(#coreGlow)" opacity=".6"/>
                <rect class="ss-box" x="78" y="98" width="64" height="64" rx="8"/>
                <path class="ss-check" d="M88 132 L108 154 L148 110"/>
            </svg>
        </div>
        <div>
            <h1 class="hero-title">ScamShield AI</h1>
            <p class="hero-subtitle" style="margin-bottom: 0;">Real-time detection for Digital Arrest calls, fake UPI screenshots (10-layer forensic lab), and KYC phishing links across 14 Indian languages.</p>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# --- 3 Separate Mode Buttons (Message / Screenshot / Call or Video Recording) ---
nav_col1, nav_col2, nav_col3 = st.columns(3)
with nav_col1:
    st.button(
        "💬 Message / URL",
        key="mode_text_btn",
        type="primary" if st.session_state.active_mode == "text" else "secondary",
        on_click=set_mode,
        args=("text",),
        width="stretch",
    )
with nav_col2:
    st.button(
        "🖼️ Screenshot / UPI",
        key="mode_image_btn",
        type="primary" if st.session_state.active_mode == "image" else "secondary",
        on_click=set_mode,
        args=("image",),
        width="stretch",
    )
with nav_col3:
    st.button(
        "🎙️ Call / Video Recording",
        key="mode_audio_btn",
        type="primary" if st.session_state.active_mode == "audio" else "secondary",
        on_click=set_mode,
        args=("audio",),
        width="stretch",
    )

st.markdown("<br>", unsafe_allow_html=True)

# --- Active Scanner Panel ---
if st.session_state.active_mode == "text":
    st.caption("⚡ Quick Demo Presets:")
    btn_cols = st.columns(len(DEMO_PRESETS))
    for idx, (col, (label, sample_text)) in enumerate(zip(btn_cols, DEMO_PRESETS.items())):
        col.button(
            label,
            key=f"preset_{idx}",
            on_click=set_demo_text,
            args=(sample_text,),
            width="stretch",
        )

    user_text = st.text_area(
        "Paste suspicious SMS, WhatsApp message, or URL:",
        key="text_input",
        height=135,
        placeholder="e.g., URGENT: Your KYC is expired...",
    )

    if st.button("🔍 Analyze Message", key="analyze_text_btn", type="primary"):
        if user_text.strip():
            run_analysis(
                text=user_text.strip(),
                language=language,
                voice_enabled=voice_enabled,
                enable_heavy_ml=enable_heavy_ml,
            )
        else:
            st.warning("Please enter a message or click a demo preset first.")

elif st.session_state.active_mode == "image":
    uploaded_img = st.file_uploader(
        "Upload a suspicious SMS, WhatsApp, or UPI payment screenshot:",
        type=["png", "jpg", "jpeg", "webp"],
        key="img_uploader",
    )
    if uploaded_img:
        st.image(uploaded_img, caption="Uploaded Screenshot", width=340)
        if st.button("🔬 Run 10-Layer Forensic Scan", key="analyze_img_btn", type="primary"):
            run_analysis(
                file_bytes=uploaded_img.getvalue(),
                mime_type=uploaded_img.type,
                language=language,
                voice_enabled=voice_enabled,
                enable_heavy_ml=enable_heavy_ml,
            )

elif st.session_state.active_mode == "audio":
    uploaded_audio = st.file_uploader(
        "Upload a suspicious phone or video call recording (Audio / WhatsApp MP4):",
        type=["mp3", "wav", "m4a", "ogg", "opus", "aac", "flac", "mp4", "webm"],
        key="audio_uploader",
    )
    if uploaded_audio:
        ext = uploaded_audio.name.rsplit(".", 1)[-1].lower() if "." in uploaded_audio.name else ""
        ext_mime_map = {
            "mp3": "audio/mpeg",
            "wav": "audio/wav",
            "m4a": "audio/mp4",
            "aac": "audio/aac",
            "ogg": "audio/ogg",
            "opus": "audio/ogg",
            "flac": "audio/flac",
            "mp4": "video/mp4",
            "webm": "video/webm",
        }
        clean_mime = ext_mime_map.get(ext) or uploaded_audio.type or "audio/mpeg"

        if clean_mime.startswith("video/"):
            st.video(uploaded_audio)
        else:
            st.audio(uploaded_audio)

        if st.button("🔍 Analyze Call Recording", key="analyze_audio_btn", type="primary"):
            run_analysis(
                file_bytes=uploaded_audio.getvalue(),
                mime_type=clean_mime,
                language=language,
                voice_enabled=voice_enabled,
                enable_heavy_ml=enable_heavy_ml,
            )

# --- Persistent Report Display ---
if st.session_state.last_report is not None:
    render_report(
        st.session_state.last_report,
        st.session_state.last_language,
        voice_enabled,
        st.session_state.last_audio_bytes,
        st.session_state.last_original_img,
        st.session_state.last_forensic_data,
    )