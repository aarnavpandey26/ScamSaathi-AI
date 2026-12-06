"""ScamSaathi AI — From suspicious messages to immediate protective action."""

from __future__ import annotations

import html
import re

import streamlit as st

from actions import (
    OFFICIAL_HELPLINE,
    OFFICIAL_PORTAL_URL,
    SYNTHETIC_DEMO_SCENARIOS,
    build_protection_plan,
    generate_synthetic_demo_screenshot,
    load_trusted_sources,
)
from complaint_generator import (
    ComplaintUserInputs,
    generate_complaint_json,
    generate_complaint_txt,
    generate_family_warning,
)
from gemini_service import (
    MAX_AUDIO_DURATION_SECONDS,
    MAX_AUDIOS_COUNT,
    MAX_IMAGES_COUNT,
    GeminiConfigError,
    GeminiInputError,
    GeminiNetworkError,
    GeminiResponseError,
    analyze_suspicious_submission,
    is_gemini_configured,
    validate_audio_attachment,
    validate_image_attachment,
)
from risk_engine import (
    assess_risk,
    defang_url,
    detect_deterministic_flags,
    inspect_urls_in_text,
    redact_sensitive_patterns,
)
from schemas import (
    MediaAttachment,
    MessageChannel,
    OutputLanguage,
    RiskAssessmentResult,
    URLInspectionResult,
    UserExposureState,
)

# ── Page config (must be first Streamlit call) ───────────────────────────────
st.set_page_config(
    page_title="ScamSaathi AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Design tokens ─────────────────────────────────────────────────────────────
_C_BG        = "#080F1C"
_C_CARD      = "#111B2C"
_C_BORDER    = "#1E2D42"
_C_EMERALD   = "#10B981"
_C_RED       = "#EF4444"
_C_AMBER     = "#F59E0B"
_C_TEXT      = "#F1F5F9"
_C_MUTED     = "#94A3B8"

# ── HTML escaping helper ──────────────────────────────────────────────────────
def _he(text: str) -> str:
    """HTML-escape any string before interpolating into unsafe_allow_html blocks."""
    return html.escape(str(text or ""), quote=True)


# ── Minimal CSS injection (safe static string — no user data interpolated) ───
_CSS = f"""
<style>
/* ── Global ── */
html, body, [data-testid="stAppViewContainer"] {{
    background-color: {_C_BG} !important;
    font-family: "Inter", "Segoe UI", system-ui, sans-serif;
}}
h1 {{ font-size: 2rem !important; font-weight: 800 !important; letter-spacing: -0.5px; }}
h2 {{ font-size: 1.35rem !important; font-weight: 700 !important; color: {_C_TEXT}; }}
h3 {{ font-size: 1.1rem  !important; font-weight: 600 !important; color: {_C_TEXT}; }}

/* ── Sidebar ── */
[data-testid="stSidebar"] {{
    background-color: {_C_CARD} !important;
    border-right: 1px solid {_C_BORDER};
}}
[data-testid="stSidebar"] .stMarkdown p {{ color: {_C_MUTED}; font-size: 0.88rem; }}

/* ── Metric cards ── */
[data-testid="stMetric"] {{
    background: {_C_CARD};
    border: 1px solid {_C_BORDER};
    border-radius: 12px;
    padding: 14px 18px !important;
}}
[data-testid="stMetricLabel"] {{ color: {_C_MUTED} !important; font-size: 0.78rem !important; text-transform: uppercase; letter-spacing: 0.5px; }}
[data-testid="stMetricValue"] {{ color: {_C_TEXT} !important; font-size: 1.15rem !important; font-weight: 700; }}

/* ── Containers with border ── */
[data-testid="stVerticalBlockBorderWrapper"] > div {{
    background: {_C_CARD} !important;
    border: 1px solid {_C_BORDER} !important;
    border-radius: 12px !important;
    padding: 14px 18px !important;
}}

/* ── Tabs ── */
[data-testid="stTabs"] [role="tab"] {{
    font-size: 0.95rem;
    font-weight: 600;
    padding: 10px 20px;
    border-radius: 8px 8px 0 0;
    color: {_C_MUTED};
}}
[data-testid="stTabs"] [role="tab"][aria-selected="true"] {{
    color: {_C_EMERALD} !important;
    border-bottom: 2px solid {_C_EMERALD} !important;
}}

/* ── Buttons — primary ── */
[data-testid="stButton"] > button[kind="primary"] {{
    background: linear-gradient(135deg, {_C_EMERALD}, #059669) !important;
    color: #fff !important;
    border: none !important;
    border-radius: 10px !important;
    font-weight: 700 !important;
    font-size: 1rem !important;
    padding: 12px 24px !important;
    transition: opacity 0.15s;
}}
[data-testid="stButton"] > button[kind="primary"]:hover {{ opacity: 0.88; }}

/* ── Buttons — secondary ── */
[data-testid="stButton"] > button:not([kind="primary"]) {{
    background: {_C_CARD} !important;
    color: {_C_TEXT} !important;
    border: 1px solid {_C_BORDER} !important;
    border-radius: 10px !important;
    font-weight: 600 !important;
}}

/* ── Expanders ── */
[data-testid="stExpander"] {{
    background: {_C_CARD} !important;
    border: 1px solid {_C_BORDER} !important;
    border-radius: 10px !important;
    margin-bottom: 8px;
}}
[data-testid="stExpander"] summary {{
    font-weight: 600;
    color: {_C_TEXT};
    padding: 10px 16px;
}}

/* ── Text inputs / textareas ── */
[data-testid="stTextInput"] input,
[data-testid="stTextArea"] textarea {{
    background: {_C_BG} !important;
    border: 1px solid {_C_BORDER} !important;
    border-radius: 8px !important;
    color: {_C_TEXT} !important;
    font-size: 0.97rem;
}}

/* ── Selectbox ── */
[data-testid="stSelectbox"] > div {{
    background: {_C_BG} !important;
    border: 1px solid {_C_BORDER} !important;
    border-radius: 8px !important;
}}

/* ── File uploader ── */
[data-testid="stFileUploader"] {{
    background: {_C_CARD} !important;
    border: 1px dashed {_C_BORDER} !important;
    border-radius: 10px !important;
    padding: 8px;
}}

/* ── Checkbox — make labels larger for accessibility ── */
[data-testid="stCheckbox"] label {{
    font-size: 1.05rem !important;
    font-weight: 500;
    color: {_C_TEXT};
}}

/* ── Alert boxes ── */
[data-testid="stAlert"] {{
    border-radius: 10px !important;
    font-size: 0.97rem;
}}

/* ── Code blocks ── */
[data-testid="stCode"] {{
    background: #0A1628 !important;
    border: 1px solid {_C_BORDER};
    border-radius: 8px;
    font-size: 0.88rem;
}}

/* ── Caption / muted text ── */
.stCaption, [data-testid="stCaptionContainer"] p {{
    color: {_C_MUTED} !important;
    font-size: 0.84rem !important;
}}

/* ── Score bar helper class ── */
.score-bar-wrap {{
    background: {_C_BORDER};
    border-radius: 999px;
    height: 14px;
    margin: 8px 0 4px;
    overflow: hidden;
}}
.score-bar-fill {{
    height: 14px;
    border-radius: 999px;
    transition: width 0.4s ease;
}}

/* ── Simple-mode large text ── */
.simple-mode-text {{
    font-size: 1.25rem !important;
    line-height: 1.8 !important;
    color: {_C_TEXT};
}}

/* ── Divider ── */
hr {{ border-color: {_C_BORDER} !important; margin: 20px 0; }}
</style>
"""

# ── Regex patterns ────────────────────────────────────────────────────────────
_ANY_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'\)\]]+", re.IGNORECASE)

_SOURCE_BADGE = {
    "text": "📝 Text",
    "screenshot": "🖼️ Screenshot",
    "audio": "🎙️ Audio",
    "cross_source": "🔀 Cross-Source",
}

_PRIORITY_BADGE = {
    "IMMEDIATE": ("🔴", "IMMEDIATE", _C_RED),
    "URGENT":    ("🟠", "URGENT",    _C_AMBER),
    "PRECAUTIONARY": ("🔵", "PRECAUTIONARY", "#60A5FA"),
}


# ── Helpers ───────────────────────────────────────────────────────────────────

def _sanitize_untrusted_text(text: str) -> str:
    """Defang URLs and escape markdown-link syntax in untrusted / LLM-extracted strings."""
    if not text:
        return ""
    defanged = _ANY_URL_RE.sub(lambda m: defang_url(m.group(0)), text)
    return defanged.replace("[", "\\[").replace("]", "\\]")


def _score_color(score: int) -> str:
    if score >= 70:
        return _C_RED
    if score >= 40:
        return _C_AMBER
    return _C_EMERALD


def _risk_icon(level: str) -> str:
    return {"High risk": "🔴", "Elevated risk": "🟠", "Limited indicators": "🟢"}.get(level, "⚪")


# ── Session state ─────────────────────────────────────────────────────────────

def _init_session_state() -> None:
    defaults: dict[str, object] = {
        "message_input": "",
        "last_analyzed_text": "",
        "selected_channel": MessageChannel.SMS.value,
        "selected_demo": "None (Paste my own message)",
        "output_language": OutputLanguage.ENGLISH.value,
        "demo_screenshot": None,
        "uploader_reset_counter": 0,
        "assessment_result": None,
        "confirmed_screenshot_text": "",
        "confirmed_audio_transcript": "",
        "screenshot_confirmed": False,
        "audio_confirmed": False,
        "local_fallback_flags": [],
        "local_fallback_urls": [],
        "last_error": None,
        "redaction_notice": None,
        "exp_clicked_link": False,
        "exp_installed_app": False,
        "exp_shared_info": False,
        "exp_transferred_money": False,
        "exp_experiencing_coercion": False,
        "complaint_txt": None,
        "complaint_json": None,
        "complaint_inputs": None,
        "family_warning_text": None,
        "family_warning_language": OutputLanguage.ENGLISH.value,
        "simple_mode": False,
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def _clear_session() -> None:
    st.session_state["message_input"] = ""
    st.session_state["last_analyzed_text"] = ""
    st.session_state["selected_demo"] = "None (Paste my own message)"
    st.session_state["demo_screenshot"] = None
    st.session_state["uploader_reset_counter"] = int(
        st.session_state.get("uploader_reset_counter", 0)
    ) + 1
    st.session_state["assessment_result"] = None
    st.session_state["confirmed_screenshot_text"] = ""
    st.session_state["confirmed_audio_transcript"] = ""
    st.session_state["screenshot_confirmed"] = False
    st.session_state["audio_confirmed"] = False
    st.session_state["local_fallback_flags"] = []
    st.session_state["local_fallback_urls"] = []
    st.session_state["last_error"] = None
    st.session_state["redaction_notice"] = None
    st.session_state["exp_clicked_link"] = False
    st.session_state["exp_installed_app"] = False
    st.session_state["exp_shared_info"] = False
    st.session_state["exp_transferred_money"] = False
    st.session_state["exp_experiencing_coercion"] = False
    st.session_state["complaint_txt"] = None
    st.session_state["complaint_json"] = None
    st.session_state["complaint_inputs"] = None
    st.session_state["family_warning_text"] = None
    st.session_state["family_warning_language"] = OutputLanguage.ENGLISH.value


def _apply_demo_selection() -> None:
    choice = st.session_state.get("selected_demo", "")
    for scenario in SYNTHETIC_DEMO_SCENARIOS:
        if scenario.title == choice:
            st.session_state["message_input"] = scenario.message
            st.session_state["selected_channel"] = scenario.channel.value
            st.session_state["assessment_result"] = None
            st.session_state["local_fallback_flags"] = []
            st.session_state["local_fallback_urls"] = []
            st.session_state["last_error"] = None
            st.session_state["redaction_notice"] = None
            return


def _load_demo_screenshot() -> None:
    st.session_state["demo_screenshot"] = generate_synthetic_demo_screenshot()
    st.session_state["assessment_result"] = None
    st.session_state["last_error"] = None


def _remove_demo_screenshot() -> None:
    st.session_state["demo_screenshot"] = None


def _mask_sensitive_numbers() -> None:
    current = st.session_state.get("message_input", "")
    if not current.strip():
        st.session_state["redaction_notice"] = "Nothing to mask yet — paste a message first."
        return
    masked, applied = redact_sensitive_patterns(current)
    st.session_state["message_input"] = masked
    if applied:
        st.session_state["redaction_notice"] = (
            "Masked locally before sending: " + ", ".join(applied) + "."
        )
    else:
        st.session_state["redaction_notice"] = (
            "No common Aadhaar/card/account/PAN/OTP/email patterns detected. "
            "Please manually remove your name, phone number, or bank details if present."
        )


def _reevaluate_with_confirmed_evidence() -> None:
    current_result: RiskAssessmentResult | None = st.session_state.get("assessment_result")
    if current_result is None:
        return
    raw_text = str(st.session_state.get("last_analyzed_text", ""))
    st.session_state["assessment_result"] = assess_risk(
        raw_text,
        current_result.assessment,
        confirmed_screenshot_text=str(st.session_state.get("confirmed_screenshot_text", "")),
        confirmed_audio_transcript=str(st.session_state.get("confirmed_audio_transcript", "")),
        screenshot_confirmed=bool(st.session_state.get("screenshot_confirmed", False)),
        audio_confirmed=bool(st.session_state.get("audio_confirmed", False)),
    )


def _collect_validated_media(
    uploaded_images: list[object],
    demo_screenshot: MediaAttachment | None,
    mic_audio: object | None,
    uploaded_audio: object | None,
) -> tuple[list[MediaAttachment], list[MediaAttachment], list[str]]:
    valid_images: list[MediaAttachment] = []
    valid_audios: list[MediaAttachment] = []
    errors: list[str] = []

    if demo_screenshot is not None:
        valid_images.append(demo_screenshot)

    if uploaded_images:
        if len(uploaded_images) + len(valid_images) > MAX_IMAGES_COUNT:
            errors.append(
                f"Too many screenshots attached. Maximum allowed is {MAX_IMAGES_COUNT} images."
            )
        for img_file in uploaded_images[: MAX_IMAGES_COUNT - len(valid_images)]:
            try:
                raw_bytes = img_file.getvalue()
                valid_images.append(validate_image_attachment(img_file.name, raw_bytes))
            except GeminiInputError as exc:
                errors.append(str(exc))

    if mic_audio is not None:
        try:
            mic_bytes = mic_audio.getvalue()
            mic_name = getattr(mic_audio, "name", None) or "mic_recording.wav"
            valid_audios.append(
                validate_audio_attachment(mic_name, mic_bytes, source_label="microphone")
            )
        except GeminiInputError as exc:
            errors.append(str(exc))

    if uploaded_audio is not None:
        try:
            aud_bytes = uploaded_audio.getvalue()
            valid_audios.append(
                validate_audio_attachment(
                    uploaded_audio.name, aud_bytes, source_label="uploaded_audio"
                )
            )
        except GeminiInputError as exc:
            errors.append(str(exc))

    return valid_images, valid_audios, errors


# ── Sidebar ───────────────────────────────────────────────────────────────────

def _render_sidebar() -> None:
    with st.sidebar:
        # Branding
        st.markdown(
            f"<h2 style='color:{_C_EMERALD};margin-bottom:0'>🛡️ ScamSaathi AI</h2>"
            f"<p style='color:{_C_MUTED};font-size:0.82rem;margin-top:4px'>"
            "Powered by Google Gemini</p>",
            unsafe_allow_html=True,
        )

        # Gemini status pill
        configured, model_info = is_gemini_configured()
        if configured:
            st.markdown(
                f"<span style='background:#064E3B;color:{_C_EMERALD};padding:4px 10px;"
                f"border-radius:999px;font-size:0.8rem;font-weight:600'>"
                f"✅ Gemini Ready · {_he(model_info)}</span>",
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                f"<span style='background:#451A03;color:{_C_AMBER};padding:4px 10px;"
                f"border-radius:999px;font-size:0.8rem;font-weight:600'>"
                f"⚠️ Gemini not configured</span>",
                unsafe_allow_html=True,
            )
            st.caption("Local red-flag checks and emergency guidance remain available.")

        st.divider()

        # Simple mode toggle
        st.toggle("🔡 Simple Mode (larger text)", key="simple_mode")
        st.caption("Simple Mode shows essential information in larger text — suitable for senior users.")

        st.divider()

        st.markdown(f"**How ScamSaathi Helps**")
        st.markdown(
            "Submit suspicious **text messages**, **screenshots** (PNG/JPG), "
            "or **voice recordings** (WAV/MP3) in **English, Hindi, Marathi, or Hinglish** "
            "— alone or together.",
        )

        st.divider()
        st.markdown("**🔒 Privacy & Safety**")
        for item in [
            "In-memory only — nothing saved to disk or GitHub",
            "Text and media are sent to Google Gemini for AI analysis",
            "Crop or redact OTPs, PINs, Aadhaar, and bank numbers first",
            "Suspicious links and QR codes are never visited or opened",
            "Rule-based scoring validates AI evidence against your input",
        ]:
            # Items are static string literals — _he() applied for consistency
            st.markdown(f"<span style='color:{_C_MUTED};font-size:0.86rem'>• {_he(item)}</span>",
                        unsafe_allow_html=True)

        st.divider()
        st.markdown("**📐 Media Limits**")
        st.markdown(
            f"<span style='color:{_C_MUTED};font-size:0.86rem'>"
            f"Screenshots: PNG/JPG, up to {MAX_IMAGES_COUNT} files, 5 MB each<br>"
            f"Audio: WAV/MP3, max 10 MB, max {int(MAX_AUDIO_DURATION_SECONDS)}s"
            "</span>",
            unsafe_allow_html=True,
        )

        st.divider()
        st.markdown("**🏛️ Official Trusted Resources (India)**")
        for src in load_trusted_sources().values():
            if src.kind == "helpline":
                st.markdown(
                    f"<span style='color:{_C_MUTED};font-size:0.86rem'>"
                    f"📞 <b style='color:{_C_TEXT}'>{_he(src.name)}</b>: "
                    f"<code style='color:{_C_EMERALD}'>{_he(src.value)}</code></span>",
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(
                    f"<span style='color:{_C_MUTED};font-size:0.86rem'>"
                    f"🔗 <a href='{_he(src.value)}' style='color:{_C_EMERALD}'>{_he(src.name)}</a></span>",
                    unsafe_allow_html=True,
                )


# ── Header ────────────────────────────────────────────────────────────────────

def _render_header() -> None:
    """App title, tagline, and permanent emergency banner."""
    # Title row
    st.markdown(
        f"<div style='display:flex;align-items:center;gap:14px;margin-bottom:4px'>"
        f"<span style='font-size:2.6rem'>🛡️</span>"
        f"<div>"
        f"<h1 style='margin:0;color:{_C_TEXT}'>ScamSaathi AI</h1>"
        f"<p style='margin:0;color:{_C_MUTED};font-size:0.95rem'>"
        f"From suspicious messages to immediate protective action"
        f" &nbsp;·&nbsp; "
        f"<span style='color:{_C_EMERALD}'>Powered by Google Gemini</span>"
        f"</p>"
        f"</div>"
        f"</div>",
        unsafe_allow_html=True,
    )

    st.divider()

    # Permanent emergency banner
    col_help, col_portal = st.columns([3, 2])
    with col_help:
        st.error(
            f"🚨 **Lost money or shared banking details?**  \n"
            f"Call India's Official National Cyber Crime Helpline **{OFFICIAL_HELPLINE}** "
            f"immediately (24×7).  \n"
            "Also contact your bank using the official number on the back of your card."
        )
    with col_portal:
        st.markdown(
            f"<div style='background:{_C_CARD};border:1px solid {_C_BORDER};"
            f"border-radius:12px;padding:16px 20px'>"
            f"<p style='color:{_C_MUTED};font-size:0.8rem;margin:0 0 8px'>OFFICIAL PORTAL</p>"
            f"<p style='color:{_C_TEXT};font-weight:700;font-size:1rem;margin:0 0 12px'>"
            f"🌐 National Cyber Crime Reporting</p>"
            f"</div>",
            unsafe_allow_html=True,
        )
        st.link_button(
            "Report at cybercrime.gov.in →",
            OFFICIAL_PORTAL_URL,
            width="stretch",
        )


# ── Input dashboard ───────────────────────────────────────────────────────────

def _render_input_dashboard() -> tuple[
    list[object], object | None, object | None
]:
    """Render the submission panel. Returns (uploaded_images, mic_audio, uploaded_audio)."""
    simple = bool(st.session_state.get("simple_mode", False))

    st.markdown(
        f"<h2 style='color:{_C_EMERALD};margin-bottom:4px'>📨 Step 1 — Submit for Analysis</h2>",
        unsafe_allow_html=True,
    )

    # Privacy notice
    with st.expander("🔒 Privacy & Media Notice — Read Before Submitting", expanded=False):
        st.warning(
            "**Before submitting text, screenshots, or recordings:**  \n"
            "• **Crop or redact** real passwords, OTPs, UPI/ATM PINs, CVVs, bank account/card "
            "numbers, Aadhaar/PAN cards, and unnecessary personal details.  \n"
            "• Submitted content is processed by the external **Google Gemini API** and is "
            "**never saved to disk or GitHub** by ScamSaathi AI.  \n"
            "• Use the **Mask Sensitive Numbers** button in the text tab to redact common patterns."
        )

    # Controls row
    ctrl1, ctrl2, ctrl3 = st.columns([1, 1, 2])
    with ctrl1:
        channel_labels = [c.value for c in MessageChannel]
        st.selectbox("📡 Channel received", options=channel_labels, key="selected_channel")
    with ctrl2:
        lang_labels = [lang.value for lang in OutputLanguage]
        st.selectbox("🌐 Explanation language", options=lang_labels, key="output_language")
    with ctrl3:
        demo_options = ["None (Paste my own message)"] + [s.title for s in SYNTHETIC_DEMO_SCENARIOS]
        st.selectbox(
            "🧪 Or try a Synthetic Demo",
            options=demo_options,
            key="selected_demo",
            on_change=_apply_demo_selection,
        )

    # Input tabs
    reset_idx = int(st.session_state.get("uploader_reset_counter", 0))
    tab_text, tab_img, tab_audio = st.tabs([
        "📝  Paste Text",
        "🖼️  Upload Screenshots",
        "🎙️  Voice / Audio",
    ])

    with tab_text:
        txt_size = "1.15rem" if simple else "0.97rem"
        st.markdown(
            f"<p style='color:{_C_MUTED};font-size:0.88rem;margin-bottom:6px'>"
            "Paste the suspicious SMS, WhatsApp, email or call description below. "
            "Supports English, Hindi, Marathi and Hinglish.</p>",
            unsafe_allow_html=True,
        )
        st.text_area(
            "Suspicious message",
            key="message_input",
            height=175 if not simple else 220,
            placeholder=(
                "Paste the suspicious message here…\n"
                "You can analyze text alone, screenshots alone, audio alone, or combine them."
            ),
            label_visibility="collapsed",
        )
        if st.session_state.get("redaction_notice"):
            st.caption(st.session_state["redaction_notice"])
        st.button("🔒 Mask Sensitive Numbers Locally", on_click=_mask_sensitive_numbers)

    with tab_img:
        st.caption(
            f"PNG, JPG, JPEG — max {MAX_IMAGES_COUNT} images, 5 MB each. "
            "ScamSaathi AI never opens links or executes QR codes."
        )
        d1, d2 = st.columns(2)
        with d1:
            st.button("🧪 Load Synthetic Demo Screenshot", on_click=_load_demo_screenshot, width="stretch")
        with d2:
            if st.session_state.get("demo_screenshot") is not None:
                st.button("✖ Remove Demo Screenshot", on_click=_remove_demo_screenshot, width="stretch")
        uploaded_images = st.file_uploader(
            "Upload screenshot image(s)",
            type=["png", "jpg", "jpeg"],
            accept_multiple_files=True,
            key=f"screenshot_uploader_{reset_idx}",
        )

    with tab_audio:
        st.caption(
            f"Record your voice or upload a WAV/MP3 file (max 10 MB, "
            f"max {int(MAX_AUDIO_DURATION_SECONDS)} seconds). "
            "English, Hindi, Marathi, or Hinglish."
        )
        a1, a2 = st.columns(2)
        with a1:
            mic_audio = st.audio_input(
                "🎤 Record voice description",
                sample_rate=16000,
                key=f"mic_audio_{reset_idx}",
            )
        with a2:
            uploaded_audio = st.file_uploader(
                "Or upload audio file (WAV / MP3)",
                type=["wav", "mp3"],
                accept_multiple_files=False,
                key=f"audio_uploader_{reset_idx}",
            )

    return uploaded_images or [], mic_audio, uploaded_audio


# ── Risk dashboard ────────────────────────────────────────────────────────────

def _render_score_gauge(score: int, level: str) -> None:
    """Render a visual score progress bar with risk level label."""
    color = _score_color(score)
    icon  = _risk_icon(level)
    # Score bar using HTML (pure static values, no user data)
    pct = score  # already 0-100
    st.markdown(
        f"<div style='background:{_C_CARD};border:1px solid {_C_BORDER};"
        f"border-radius:14px;padding:20px 24px;margin-bottom:16px'>"
        f"<div style='display:flex;justify-content:space-between;align-items:baseline'>"
        f"<span style='color:{_C_MUTED};font-size:0.8rem;text-transform:uppercase;"
        f"letter-spacing:1px;font-weight:600'>HEURISTIC WARNING SCORE</span>"
        f"<span style='font-size:2.4rem;font-weight:800;color:{color}'>{score}<span "
        f"style='font-size:1.2rem;color:{_C_MUTED}'>/100</span></span>"
        f"</div>"
        f"<div class='score-bar-wrap'>"
        f"<div class='score-bar-fill' style='width:{pct}%;background:{color}'></div>"
        f"</div>"
        f"<div style='display:flex;align-items:center;gap:8px;margin-top:8px'>"
        f"<span style='font-size:1.4rem'>{_he(icon)}</span>"
        f"<span style='font-size:1.15rem;font-weight:700;color:{color}'>{_he(level)}</span>"
        f"</div>"
        f"<p style='color:{_C_MUTED};font-size:0.8rem;margin:6px 0 0'>"
        f"Rule-based warning indicators only — NOT a verified fraud probability</p>"
        f"</div>",
        unsafe_allow_html=True,
    )


def _render_risk_banner(result: RiskAssessmentResult) -> None:
    level = result.risk_level
    score = result.risk_score

    _render_score_gauge(score, level)

    if result.insufficient_evidence:
        st.warning(
            f"⚠️ **Insufficient Evidence:** {result.insufficient_evidence_reason or ''}  \n"
            "Always verify independently through official channels before trusting or acting."
        )
    st.info(result.distinction_notice)


def _render_url_inspections(inspections: list[URLInspectionResult]) -> None:
    st.markdown(
        f"<h3 style='margin-top:20px'>🔗 Offline URL Structural Inspection</h3>",
        unsafe_allow_html=True,
    )
    if not inspections:
        st.caption("No web links detected.")
        return
    st.caption(
        "Offline structural analysis only (Python urllib.parse) — NOT a live reputation, "
        "DNS, or maliciousness check. All links are defanged and never opened."
    )
    for ui in inspections:
        with st.container(border=True):
            st.code(ui.defanged_url, language=None)
            st.caption(f"Hostname: {ui.hostname or 'Unreadable / Malformed'}")
            if ui.structural_flags:
                for flag in ui.structural_flags:
                    st.markdown(f"<span style='color:{_C_AMBER}'>⚠️ {_he(flag)}</span>",
                                unsafe_allow_html=True)
            else:
                st.caption("No structural anomalies — but never open unverified links.")


def _render_multimodal_confirmation(result: RiskAssessmentResult) -> None:
    a = result.assessment
    has_ss = "screenshot" in a.sources_analyzed or bool(
        a.extracted_screenshot_text or a.screenshot_visual_observations
    )
    has_au = "audio" in a.sources_analyzed or bool(
        a.audio_transcript or a.unclear_speech_flags
    )
    if not (has_ss or has_au):
        return

    st.markdown(
        f"<h3 style='margin-top:20px'>✅ Review & Confirm AI-Extracted Evidence</h3>",
        unsafe_allow_html=True,
    )
    st.warning(
        "**Unconfirmed Until Reviewed:** AI screenshot readings and audio transcripts may contain "
        "OCR or speech errors. Review, edit if needed, then confirm to update the risk score."
    )

    if has_ss:
        with st.expander("🖼️ Screenshot Text & Visual Interpretation", expanded=True):
            st.checkbox(
                "✅ I confirm the screenshot text below accurately reflects my screenshot",
                key="screenshot_confirmed",
            )
            st.text_area(
                "Extracted / Confirmed Screenshot Text (editable)",
                key="confirmed_screenshot_text",
                height=110,
            )
            if a.screenshot_visual_observations:
                st.markdown(f"**Visual Warning Signs Observed by AI:**")
                for obs in a.screenshot_visual_observations:
                    st.markdown(f"- {_sanitize_untrusted_text(obs)}")

    if has_au:
        with st.expander("🎙️ Voice / Audio Transcript", expanded=True):
            st.checkbox(
                "✅ I confirm the audio transcript below accurately reflects the recording",
                key="audio_confirmed",
            )
            st.text_area(
                "Extracted / Confirmed Audio Transcript (editable)",
                key="confirmed_audio_transcript",
                height=110,
            )
            if a.unclear_speech_flags:
                st.warning("**Unclear or Muffled Speech Flagged:**")
                for flag in a.unclear_speech_flags:
                    st.markdown(f"- {_sanitize_untrusted_text(flag)}")

    st.button(
        "🔄 Apply Confirmation / Corrections & Re-score",
        on_click=_reevaluate_with_confirmed_evidence,
        type="primary",
    )

    if a.contradictory_information:
        st.warning("**⚠️ Contradictory Information Detected:**")
        for c in a.contradictory_information:
            st.markdown(f"- {_sanitize_untrusted_text(c)}")


def _render_assessment_details(result: RiskAssessmentResult) -> None:
    a = result.assessment
    simple = bool(st.session_state.get("simple_mode", False))

    # ── Top metrics row ──────────────────────────────────────────────────────
    m1, m2, m3, m4 = st.columns(4)
    with m1:
        st.metric("🎯 Suspected Category", a.suspected_category.value)
    with m2:
        st.metric("🌐 Detected Language", a.detected_language)
    with m3:
        st.metric("🏢 Claimed Organisation", a.claimed_organization or "None stated")
    with m4:
        sources_label = ", ".join(_SOURCE_BADGE.get(s, s) for s in a.sources_analyzed) or "📝 Text"
        st.metric("📂 Sources Analyzed", sources_label)

    if a.secondary_categories:
        sec = ", ".join(c.value for c in a.secondary_categories)
        st.caption(f"Related patterns: {sec} · Explanation: {a.preferred_output_language}")
    else:
        st.caption(f"Explanation language: {a.preferred_output_language}")

    # ── Plain-language summary ───────────────────────────────────────────────
    st.markdown(f"<h3 style='margin-top:20px'>💬 Plain-Language Summary</h3>", unsafe_allow_html=True)
    summary_style = "simple-mode-text" if simple else ""
    st.markdown(
        f"<p class='{summary_style}'>{_he(_sanitize_untrusted_text(a.summary_plain_language))}</p>",
        unsafe_allow_html=True,
    )

    # ── Risk score breakdown ─────────────────────────────────────────────────
    st.markdown(
        f"<h3 style='margin-top:20px'>📊 Transparent Risk Score Breakdown</h3>",
        unsafe_allow_html=True,
    )
    if result.triggered_indicators:
        for item in result.triggered_indicators:
            basis_map = {
                "both": "Deterministic rule + Verified AI evidence",
                "deterministic_text": "Deterministic rule",
                "validated_gemini_evidence": "Verified AI evidence",
            }
            basis = basis_map.get(item.source_basis, item.source_basis)
            color = _score_color(item.weight)
            st.markdown(
                f"<div style='background:{_C_CARD};border:1px solid {_C_BORDER};"
                f"border-radius:10px;padding:12px 16px;margin-bottom:8px'>"
                f"<div style='display:flex;justify-content:space-between;align-items:center'>"
                f"<span style='color:{_C_TEXT};font-weight:600'>{_he(item.label)}</span>"
                f"<span style='background:{color}22;color:{color};padding:3px 10px;"
                f"border-radius:999px;font-size:0.85rem;font-weight:700'>+{item.weight} pts</span>"
                f"</div>"
                f"<p style='color:{_C_MUTED};font-size:0.82rem;margin:4px 0 2px'>{_he(basis)}</p>"
                f"<code style='font-size:0.82rem;color:{_C_TEXT}'>"
                f"{_he(_sanitize_untrusted_text(item.evidence_excerpt[:160]))}</code>"
                f"</div>",
                unsafe_allow_html=True,
            )
    else:
        st.caption("No weighted indicators confirmed against the submitted input.")

    if result.negation_context_notes:
        with st.expander("🛡️ Protective Context Handled (Not Penalised)"):
            for note in result.negation_context_notes:
                st.markdown(f"- {_sanitize_untrusted_text(note)}")

    if result.rejected_unverified_indicators:
        with st.expander(
            f"🚫 Excluded Unverified AI Indicators ({len(result.rejected_unverified_indicators)})"
        ):
            st.caption(
                "These AI indicators were NOT awarded points because their quoted evidence "
                "could not be verified in the submitted input, or came from a negated warning."
            )
            for rej in result.rejected_unverified_indicators:
                st.markdown(
                    f"- **{_sanitize_untrusted_text(rej.title)}** — unverified quote: "
                    f"`{_sanitize_untrusted_text(rej.evidence_quote)}`"
                )

    # ── Evidence confirmation ────────────────────────────────────────────────
    _render_multimodal_confirmation(result)

    # ── Verified indicators ──────────────────────────────────────────────────
    st.markdown(
        f"<h3 style='margin-top:20px'>🔍 Verified Suspicious Indicators</h3>",
        unsafe_allow_html=True,
    )
    if result.validated_gemini_indicators:
        sev_color = {"high": _C_RED, "medium": _C_AMBER, "low": "#60A5FA"}
        sev_icon  = {"high": "🔴", "medium": "🟠", "low": "🟡"}
        for idx, ind in enumerate(result.validated_gemini_indicators, 1):
            sc = sev_color.get(ind.severity, _C_MUTED)
            si = sev_icon.get(ind.severity, "⚪")
            src = _SOURCE_BADGE.get(ind.source, ind.source)
            header = (
                f"{si} {_sanitize_untrusted_text(ind.title)} "
                f"({_sanitize_untrusted_text(ind.category)}) · {src}"
            )
            with st.expander(header, expanded=(idx <= 3)):
                if simple:
                    st.markdown(
                        f"<p class='simple-mode-text'>{_he(_sanitize_untrusted_text(ind.simple_explanation))}</p>",
                        unsafe_allow_html=True,
                    )
                else:
                    st.write(_sanitize_untrusted_text(ind.simple_explanation))
                st.markdown("**Quoted evidence:**")
                st.code(_sanitize_untrusted_text(ind.evidence_quote), language=None)
    else:
        st.caption("No verified AI indicators matched the submitted input.")

    # ── URL inspections ──────────────────────────────────────────────────────
    _render_url_inspections(result.url_inspections)

    # ── Extracted details ────────────────────────────────────────────────────
    st.markdown(
        f"<h3 style='margin-top:20px'>📋 Extracted Details & Evidence</h3>",
        unsafe_allow_html=True,
    )
    col_l, col_r = st.columns(2)
    with col_l:
        with st.container(border=True):
            st.markdown(f"**🚨 Suspicious Requests**")
            if a.suspicious_requests:
                for item in a.suspicious_requests:
                    st.markdown(f"- {_sanitize_untrusted_text(item)}")
            else:
                st.caption("None explicitly stated.")

            st.markdown(f"**💸 Payment Demands**")
            if a.payment_demands:
                for item in a.payment_demands:
                    st.markdown(f"- {_sanitize_untrusted_text(item)}")
            else:
                st.caption("No direct payment demand extracted.")

    with col_r:
        with st.container(border=True):
            st.markdown(f"**⏰ Urgency & Pressure Tactics**")
            if a.urgency_indicators:
                for item in a.urgency_indicators:
                    st.markdown(f"- {_sanitize_untrusted_text(item)}")
            else:
                st.caption("None extracted.")

            st.markdown(f"**🎭 Impersonation Indicators**")
            if a.impersonation_indicators:
                for item in a.impersonation_indicators:
                    st.markdown(f"- {_sanitize_untrusted_text(item)}")
            else:
                st.caption("None extracted.")

    if result.deterministic_flags:
        with st.expander("🔧 Local Rule Engine Observations"):
            for flag in result.deterministic_flags:
                st.markdown(f"- {_sanitize_untrusted_text(flag)}")

    with st.expander("📂 Evidence by Source & Uncertainties"):
        st.markdown("**Source-Tagged Evidence:**")
        if a.source_tagged_evidence:
            for ev in a.source_tagged_evidence:
                src_badge = _SOURCE_BADGE.get(ev.source, ev.source)
                st.markdown(f"- **{src_badge}:**")
                st.code(_sanitize_untrusted_text(ev.detail), language=None)
        elif a.supporting_evidence:
            for snippet in a.supporting_evidence:
                st.code(_sanitize_untrusted_text(snippet), language=None)
        else:
            st.caption("No evidence snippets listed.")

        st.markdown("**What Cannot Be Verified From Submitted Inputs Alone:**")
        if a.missing_context_or_uncertainties:
            for note in a.missing_context_or_uncertainties:
                st.markdown(f"- {_sanitize_untrusted_text(note)}")
        else:
            st.caption(
                "Sender identity and external websites cannot be verified from submitted inputs alone."
            )


# ── Protective action dashboard ───────────────────────────────────────────────

def _render_exposure_and_actions(result: RiskAssessmentResult | None) -> None:
    st.divider()
    st.markdown(
        f"<h2 style='color:{_C_EMERALD};margin-bottom:4px'>🧭 Step 2 — What Has Happened?</h2>",
        unsafe_allow_html=True,
    )
    st.warning(
        "⚠️ **Safety Reminder:** Never type your OTP, UPI PIN, ATM PIN, CVV, or full bank "
        "account number anywhere on this page. Only tick the situations that apply to you."
    )

    simple = bool(st.session_state.get("simple_mode", False))
    cb_style = "simple-mode-text" if simple else ""

    c1, c2 = st.columns(2)
    with c1:
        with st.container(border=True):
            st.checkbox("🔗 I clicked a link in the message or screenshot", key="exp_clicked_link")
            st.checkbox("🔑 I entered or shared sensitive info (OTP, PIN, password, card/bank details)", key="exp_shared_info")
            st.checkbox("📱 I installed a suspicious or remote-access app (AnyDesk, TeamViewer, .apk)", key="exp_installed_app")
    with c2:
        with st.container(border=True):
            st.checkbox("💸 I transferred money or approved a UPI / QR payment", key="exp_transferred_money")
            st.checkbox("😰 I am experiencing coercion, arrest threats, or pressure to keep this secret", key="exp_experiencing_coercion")

    exposure = UserExposureState(
        clicked_link=bool(st.session_state["exp_clicked_link"]),
        installed_app=bool(st.session_state["exp_installed_app"]),
        shared_sensitive_info=bool(st.session_state["exp_shared_info"]),
        transferred_money=bool(st.session_state["exp_transferred_money"]),
        experiencing_coercion=bool(st.session_state["exp_experiencing_coercion"]),
    )
    plan = build_protection_plan(exposure=exposure, assessment_result=result)

    st.markdown(
        f"<h2 style='color:{_C_EMERALD};margin:24px 0 8px'>🛡️ Step 3 — Protective Action Plan</h2>",
        unsafe_allow_html=True,
    )

    # Headline
    if plan.emergency_level == "EMERGENCY_FINANCIAL_OR_REMOTE_ACCESS":
        st.error(f"🚨 **{plan.headline}**")
    elif plan.emergency_level == "HIGH_ALERT_EXPOSURE":
        st.warning(f"⚠️ **{plan.headline}**")
    else:
        st.success(f"🛡️ **{plan.headline}**")

    # Helpline & portal
    h1, h2 = st.columns(2)
    with h1:
        st.markdown(
            f"<div style='background:#064E3B;border:1px solid #065F46;"
            f"border-radius:12px;padding:16px 20px'>"
            f"<p style='color:{_C_MUTED};font-size:0.78rem;margin:0 0 4px'>FINANCIAL FRAUD HELPLINE</p>"
            f"<p style='color:{_C_EMERALD};font-size:2rem;font-weight:800;margin:0'>"
            f"📞 {plan.helpline_number}</p>"
            f"<p style='color:{_C_MUTED};font-size:0.84rem;margin:6px 0 0'>"
            f"Available 24×7 across India. If money was sent, call your bank first "
            f"(number on back of card), then call {OFFICIAL_HELPLINE}.</p>"
            f"</div>",
            unsafe_allow_html=True,
        )
    with h2:
        st.markdown(
            f"<div style='background:{_C_CARD};border:1px solid {_C_BORDER};"
            f"border-radius:12px;padding:16px 20px;margin-bottom:8px'>"
            f"<p style='color:{_C_MUTED};font-size:0.78rem;margin:0 0 4px'>OFFICIAL PORTAL</p>"
            f"<p style='color:{_C_TEXT};font-weight:700;margin:0 0 10px'>🌐 cybercrime.gov.in</p>"
            f"</div>",
            unsafe_allow_html=True,
        )
        st.link_button(f"File Complaint at {plan.portal_url} →", plan.portal_url, width="stretch")

    # Action cards
    for action in plan.actions:
        icon, label, color = _PRIORITY_BADGE.get(
            action.priority, ("🔵", action.priority, "#60A5FA")
        )
        with st.container(border=True):
            st.markdown(
                f"<div style='display:flex;align-items:center;gap:10px;margin-bottom:8px'>"
                f"<span style='background:{color}22;color:{color};padding:3px 10px;"
                f"border-radius:999px;font-size:0.82rem;font-weight:700'>{icon} {label}</span>"
                f"<span style='font-weight:700;font-size:1.0rem;color:{_C_TEXT}'>{_he(action.title)}</span>"
                f"</div>",
                unsafe_allow_html=True,
            )
            for step in action.steps:
                step_size = "1.1rem" if simple else "0.95rem"
                st.markdown(
                    f"<p style='margin:4px 0;font-size:{step_size};color:{_C_TEXT}'>• {_he(step)}</p>",
                    unsafe_allow_html=True,
                )
            if action.trusted_sources:
                src_links: list[str] = []
                for src in action.trusted_sources:
                    if src.kind == "helpline":
                        src_links.append(f"{src.name}: `{src.value}`")
                    else:
                        src_links.append(f"[{src.name}]({src.value})")
                st.caption("Official Sources: " + " | ".join(src_links))

    # Collapsible sections
    with st.expander("🏛️ All Official Indian Cyber & RBI Resources", expanded=False):
        for src in plan.trusted_sources:
            if src.kind == "helpline":
                st.markdown(f"- **{src.name}:** `{src.value}` — {src.description}")
            else:
                st.markdown(f"- **[{src.name}]({src.value})** — {src.description}")

    with st.expander("❌ What NOT to Do (Critical Rules)", expanded=True):
        for rule in plan.do_not_do:
            rule_size = "1.1rem" if simple else "0.97rem"
            st.markdown(
                f"<p style='font-size:{rule_size};color:{_C_TEXT}'>❌ {_he(rule)}</p>",
                unsafe_allow_html=True,
            )

    with st.expander("📝 Prepared Notes for Bank / 1930 / cybercrime.gov.in"):
        st.caption(
            "ScamSaathi AI never files complaints automatically. Use these notes as a "
            "checklist when speaking to your bank, calling 1930, or filing your report."
        )
        st.code(plan.incident_notes_template, language=None)


# ── Complaint generator ───────────────────────────────────────────────────────

def _render_complaint_generator(result: RiskAssessmentResult) -> None:
    st.divider()
    st.markdown(
        f"<h2 style='color:{_C_EMERALD};margin-bottom:4px'>📋 Cybercrime Complaint Draft</h2>",
        unsafe_allow_html=True,
    )
    st.warning(
        "**DRAFT ONLY — NOT SUBMITTED.** This tool generates a complaint draft to help you file "
        "a report at cybercrime.gov.in or call 1930. ScamSaathi AI never submits reports or "
        "contacts any authority automatically.  \n"
        "Remove any OTP, PIN, CVV, or Aadhaar number before sharing this draft."
    )

    cp1, cp2 = st.columns(2)
    with cp1:
        st.link_button("🌐 File Complaint at cybercrime.gov.in →", OFFICIAL_PORTAL_URL, width="stretch")
    with cp2:
        st.markdown(
            f"<div style='background:#064E3B;border:1px solid #065F46;"
            f"border-radius:10px;padding:12px 16px;text-align:center'>"
            f"<p style='margin:0;font-size:1.3rem;font-weight:800;color:{_C_EMERALD}'>"
            f"📞 {OFFICIAL_HELPLINE}</p>"
            f"<p style='margin:0;font-size:0.8rem;color:{_C_MUTED}'>Financial Cyber Fraud Helpline (24×7)</p>"
            f"</div>",
            unsafe_allow_html=True,
        )

    channel = MessageChannel(st.session_state.get("selected_channel", MessageChannel.OTHER.value))
    screenshot_confirmed = bool(st.session_state.get("screenshot_confirmed", False))
    audio_confirmed = bool(st.session_state.get("audio_confirmed", False))

    st.markdown(
        f"<p style='color:{_C_MUTED};font-size:0.88rem;margin:12px 0 4px'>"
        "Only fill in what you actually know. ScamSaathi AI will NEVER invent amounts, "
        "dates, names, or reference numbers. Leave fields blank if unknown.</p>",
        unsafe_allow_html=True,
    )

    with st.expander("📝 Enter Incident Details (Optional but Recommended)", expanded=True):
        ci1, ci2 = st.columns(2)
        with ci1:
            st.text_input("Incident Date (e.g., 06 December 2026)", key="cg_incident_date",
                          placeholder="Leave blank if unknown")
            st.text_input("Financial Loss in INR (if any)", key="cg_financial_loss",
                          placeholder="e.g., 15000 — leave blank if nil or unknown")
            st.text_input("UPI Transaction ID / UTR Reference", key="cg_utr",
                          placeholder="Leave blank if unavailable")
        with ci2:
            st.text_input("Incident Time (e.g., 3:45 PM)", key="cg_incident_time",
                          placeholder="Leave blank if unknown")
            st.text_input("Bank or Payment Platform", key="cg_bank",
                          placeholder="e.g., SBI, PhonePe — leave blank if unknown")
            st.text_input("Sender Phone / Email / UPI ID", key="cg_sender",
                          placeholder="From the suspicious message — leave blank if unavailable")

        st.text_area("Additional actions you already took", key="cg_actions_taken", height=68,
                     placeholder="e.g., called bank, changed password, uninstalled app…")
        st.text_area("Available evidence (describe)", key="cg_evidence", height=68,
                     placeholder="e.g., screenshots saved, SMS received on number ending XXXX…")
        st.text_area("Any other incident details", key="cg_extra", height=68,
                     placeholder="Anything else that may help the complaint…")

    if st.button("📋 Generate Complaint Draft", type="primary"):
        exposure = UserExposureState(
            clicked_link=bool(st.session_state.get("exp_clicked_link", False)),
            installed_app=bool(st.session_state.get("exp_installed_app", False)),
            shared_sensitive_info=bool(st.session_state.get("exp_shared_info", False)),
            transferred_money=bool(st.session_state.get("exp_transferred_money", False)),
            experiencing_coercion=bool(st.session_state.get("exp_experiencing_coercion", False)),
        )
        inputs = ComplaintUserInputs(
            incident_date=st.session_state.get("cg_incident_date", ""),
            incident_time=st.session_state.get("cg_incident_time", ""),
            financial_loss_inr=st.session_state.get("cg_financial_loss", ""),
            bank_name=st.session_state.get("cg_bank", ""),
            utr_reference=st.session_state.get("cg_utr", ""),
            sender_contact=st.session_state.get("cg_sender", ""),
            additional_details=st.session_state.get("cg_extra", ""),
            actions_already_taken=st.session_state.get("cg_actions_taken", ""),
            available_evidence=st.session_state.get("cg_evidence", ""),
        )
        st.session_state["complaint_inputs"] = inputs
        st.session_state["complaint_txt"] = generate_complaint_txt(
            result, exposure, inputs,
            screenshot_confirmed=screenshot_confirmed,
            audio_confirmed=audio_confirmed,
            channel=channel,
        )
        st.session_state["complaint_json"] = generate_complaint_json(
            result, exposure, inputs,
            screenshot_confirmed=screenshot_confirmed,
            audio_confirmed=audio_confirmed,
            channel=channel,
        )

    complaint_txt: str | None = st.session_state.get("complaint_txt")
    complaint_json: str | None = st.session_state.get("complaint_json")

    if complaint_txt:
        st.markdown(f"<h3>📄 Complaint Draft Preview (Editable)</h3>", unsafe_allow_html=True)
        st.caption(
            "Review and edit the draft below before downloading. "
            "Do NOT add OTP, PIN, CVV, Aadhaar, or bank account numbers."
        )
        edited_txt = st.text_area(
            "Complaint draft",
            value=complaint_txt,
            height=420,
            key="complaint_preview_area",
            label_visibility="collapsed",
        )
        dl1, dl2 = st.columns(2)
        with dl1:
            st.download_button(
                "⬇️ Download as TXT",
                data=edited_txt.encode("utf-8"),
                file_name="scamsaathi_complaint_draft.txt",
                mime="text/plain",
            )
        with dl2:
            st.download_button(
                "⬇️ Download as JSON",
                data=(complaint_json or "").encode("utf-8"),
                file_name="scamsaathi_complaint_draft.json",
                mime="application/json",
            )
        st.caption(
            f"⚠️ This draft has NOT been submitted. "
            f"File at {OFFICIAL_PORTAL_URL} or call {OFFICIAL_HELPLINE}."
        )


# ── Family protection ─────────────────────────────────────────────────────────

def _render_family_protection(result: RiskAssessmentResult) -> None:
    st.divider()
    st.markdown(
        f"<h2 style='color:{_C_EMERALD};margin-bottom:4px'>👨‍👩‍👧 Family Protection Mode</h2>",
        unsafe_allow_html=True,
    )
    st.caption(
        "Generate a simple warning message in your family's language to share with "
        "parents, grandparents, or relatives. Uses fixed templates — no extra AI call needed."
    )

    lang_options = [lang.value for lang in OutputLanguage]
    selected_lang_val = st.selectbox(
        "Warning language for family member",
        options=lang_options,
        index=lang_options.index(
            st.session_state.get("family_warning_language", OutputLanguage.ENGLISH.value)
        ),
        key="family_lang_select",
    )
    st.session_state["family_warning_language"] = selected_lang_val

    if st.button("📢 Generate Family Warning Message", type="primary"):
        lang = OutputLanguage(selected_lang_val)
        st.session_state["family_warning_text"] = generate_family_warning(
            result, language=lang, claimed_organization=result.assessment.claimed_organization
        )

    warning_text: str | None = st.session_state.get("family_warning_text")
    if warning_text:
        st.markdown(f"<h3>💬 Family Warning Message (Editable & Copyable)</h3>",
                    unsafe_allow_html=True)
        st.caption(
            "Review and edit below. Do NOT include OTP, PIN, Aadhaar, or account numbers before sharing."
        )
        edited_warning = st.text_area(
            "Family warning",
            value=warning_text,
            height=320,
            key="family_warning_preview",
            label_visibility="collapsed",
        )
        st.download_button(
            "⬇️ Download Warning as TXT",
            data=edited_warning.encode("utf-8"),
            file_name="scamsaathi_family_warning.txt",
            mime="text/plain",
        )
        st.caption(
            "No clickable links and no personal information. "
            "Copy and paste into WhatsApp, SMS, or a family group."
        )


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    """Main Streamlit entry point."""
    _init_session_state()

    # Inject design system CSS (static string only — no user data)
    st.html(_CSS)

    _render_sidebar()
    _render_header()

    st.divider()

    # ── Input dashboard ──────────────────────────────────────────────────────
    uploaded_images, mic_audio, uploaded_audio = _render_input_dashboard()

    demo_shot: MediaAttachment | None = st.session_state.get("demo_screenshot")
    valid_images, valid_audios, media_errors = _collect_validated_media(
        uploaded_images=uploaded_images,
        demo_screenshot=demo_shot,
        mic_audio=mic_audio,
        uploaded_audio=uploaded_audio,
    )

    # Screenshot preview (inside images tab — accessed via re-entry pattern)
    reset_idx = int(st.session_state.get("uploader_reset_counter", 0))
    if valid_images:
        st.markdown("**🖼️ Screenshot Preview** (Crop/redact sensitive info before analyzing)")
        img_cols = st.columns(min(len(valid_images), 3))
        for col, img in zip(img_cols, valid_images):
            with col:
                size_kb = img.size_bytes / 1024
                st.image(img.data, caption=f"{img.filename} ({size_kb:.0f} KB)", width="stretch")

    if valid_audios:
        st.markdown("**🎙️ Audio Preview**")
        for aud in valid_audios:
            dur_str = f"{aud.duration_seconds:.1f}s" if aud.duration_seconds else "unknown duration"
            st.caption(f"{aud.filename} ({aud.source_label}, {dur_str})")
            st.audio(aud.data, format=aud.mime_type)

    if media_errors:
        for err in media_errors:
            st.error(err)

    # Submission summary
    raw_text = (st.session_state.get("message_input") or "").strip()
    parts: list[str] = []
    if raw_text:
        parts.append(f"📝 Text ({len(raw_text)} chars)")
    if valid_images:
        parts.append(f"🖼️ {len(valid_images)} screenshot(s)")
    if valid_audios:
        parts.append(f"🎙️ {len(valid_audios)} audio clip(s)")

    st.markdown(
        f"<p style='color:{_C_MUTED};font-size:0.88rem;margin:8px 0'>"
        f"Ready to analyze: "
        f"<strong style='color:{_C_TEXT}'>"
        f"{'  ·  '.join(parts) if parts else 'Nothing added yet'}"
        f"</strong></p>",
        unsafe_allow_html=True,
    )

    # Analyze / Clear buttons
    btn_col, clr_col = st.columns([4, 1])
    with btn_col:
        analyze_clicked = st.button(
            "🔍  Analyze Submitted Evidence",
            type="primary",
            width="stretch",
        )
    with clr_col:
        st.button("🗑️ Clear", on_click=_clear_session, width="stretch")

    # ── Analysis logic ───────────────────────────────────────────────────────
    if analyze_clicked:
        st.session_state["last_error"] = None
        st.session_state["complaint_txt"] = None
        st.session_state["complaint_json"] = None
        st.session_state["complaint_inputs"] = None
        st.session_state["family_warning_text"] = None

        if media_errors:
            st.session_state["assessment_result"] = None
            st.session_state["last_error"] = (
                "Please fix or remove the invalid media file(s) shown above before analyzing."
            )
        elif not raw_text and not valid_images and not valid_audios:
            st.session_state["assessment_result"] = None
            st.session_state["local_fallback_flags"] = []
            st.session_state["local_fallback_urls"] = []
            st.session_state["last_error"] = (
                "Please paste a message, upload a screenshot, or record/upload audio before analyzing."
            )
        else:
            channel = MessageChannel(st.session_state["selected_channel"])
            out_lang = OutputLanguage(st.session_state["output_language"])
            local_flags = detect_deterministic_flags(raw_text) if raw_text else []
            local_urls  = inspect_urls_in_text(raw_text) if raw_text else []
            try:
                with st.spinner("🔍 Analyzing with Gemini AI — please wait…"):
                    gemini_assessment = analyze_suspicious_submission(
                        message=raw_text,
                        channel=channel,
                        images=valid_images,
                        audios=valid_audios,
                        output_language=out_lang,
                    )
                st.session_state["last_analyzed_text"] = raw_text
                st.session_state["confirmed_screenshot_text"] = (
                    gemini_assessment.extracted_screenshot_text or ""
                )
                st.session_state["confirmed_audio_transcript"] = (
                    gemini_assessment.audio_transcript or ""
                )
                has_ss_evidence = bool(
                    gemini_assessment.extracted_screenshot_text
                    or gemini_assessment.screenshot_visual_observations
                )
                has_au_evidence = bool(
                    gemini_assessment.audio_transcript
                    or gemini_assessment.unclear_speech_flags
                )
                st.session_state["screenshot_confirmed"] = not has_ss_evidence
                st.session_state["audio_confirmed"]      = not has_au_evidence
                st.session_state["assessment_result"] = assess_risk(
                    raw_text,
                    gemini_assessment,
                    screenshot_confirmed=st.session_state["screenshot_confirmed"],
                    audio_confirmed=st.session_state["audio_confirmed"],
                )
                st.session_state["local_fallback_flags"] = []
                st.session_state["local_fallback_urls"]  = []
            except (GeminiInputError, GeminiConfigError, GeminiNetworkError, GeminiResponseError) as exc:
                st.session_state["assessment_result"] = None
                st.session_state["local_fallback_flags"] = local_flags
                st.session_state["local_fallback_urls"]  = local_urls
                st.session_state["last_error"] = str(exc)

    # ── Error / fallback display ─────────────────────────────────────────────
    if st.session_state.get("last_error"):
        st.error(st.session_state["last_error"])
        fallback_flags: list[str] = st.session_state.get("local_fallback_flags") or []
        fallback_urls: list[URLInspectionResult] = st.session_state.get("local_fallback_urls") or []
        if fallback_flags or fallback_urls:
            st.warning(
                "**⚡ Offline Deterministic Red-Flag Check:** "
                "Even though AI analysis could not run, the local rule engine observed:"
            )
            for flag in fallback_flags:
                st.markdown(f"- {_sanitize_untrusted_text(flag)}")
            if fallback_urls:
                _render_url_inspections(fallback_urls)

    # ── Results ──────────────────────────────────────────────────────────────
    result: RiskAssessmentResult | None = st.session_state.get("assessment_result")
    if result is not None:
        st.divider()
        st.markdown(
            f"<h2 style='color:{_C_EMERALD};margin-bottom:4px'>📊 Risk Assessment Dashboard</h2>",
            unsafe_allow_html=True,
        )
        _render_risk_banner(result)
        _render_assessment_details(result)

    _render_exposure_and_actions(result)

    if result is not None:
        _render_complaint_generator(result)
        _render_family_protection(result)


if __name__ == "__main__":
    main()
