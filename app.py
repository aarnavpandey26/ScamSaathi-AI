"""ScamSaathi AI — Streamlit application orchestration and session state management."""

from __future__ import annotations

import hashlib
from typing import Any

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
    _build_missing_info_list,
    generate_complaint_json,
    generate_complaint_txt,
    generate_family_warning,
)
from gemini_service import (
    MAX_AUDIO_DURATION_SECONDS,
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
    detect_deterministic_flags,
    inspect_urls_in_text,
    redact_sensitive_patterns,
)
from schemas import (
    GeminiScamAssessment,
    MediaAttachment,
    MessageChannel,
    OutputLanguage,
    ProtectionPlan,
    RiskAssessmentResult,
    URLInspectionResult,
    UserExposureState,
)
from ui_components import (
    render_assessment_details,
    render_complaint_form_and_preview,
    render_family_protection_section,
    render_header,
    render_media_previews,
    render_protection_plan_section,
    render_risk_banner,
    render_sidebar,
    render_url_inspections,
)
from ui_styles import APP_CSS, C_EMERALD, C_MUTED, C_TEXT, sanitize_untrusted_text

# ── Page config (must be first Streamlit call) ───────────────────────────────
st.set_page_config(
    page_title="ScamSaathi AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

_COMPLAINT_INPUT_KEYS = (
    "cg_incident_date",
    "cg_incident_time",
    "cg_financial_loss",
    "cg_bank",
    "cg_utr",
    "cg_sender",
    "cg_actions_taken",
    "cg_evidence",
    "cg_extra",
)


def _compute_risk_signature(
    raw_text: str,
    assessment: GeminiScamAssessment,
    confirmed_ss: str,
    confirmed_au: str,
    ss_confirmed: bool,
    au_confirmed: bool,
) -> tuple[object, ...]:
    """Build deterministic signature for evidence state to prevent redundant risk re-scoring."""
    return (
        raw_text,
        id(assessment),
        confirmed_ss if ss_confirmed else "",
        confirmed_au if au_confirmed else "",
        ss_confirmed,
        au_confirmed,
    )


def _init_session_state() -> None:
    """Initialize ephemeral in-memory session state (nothing written to disk)."""
    defaults: dict[str, object] = {
        "message_input": "",
        "last_analyzed_text": "",
        "selected_channel": MessageChannel.SMS.value,
        "selected_demo": "None (Paste my own message)",
        "output_language": OutputLanguage.ENGLISH.value,
        "demo_screenshot": None,
        "uploader_reset_counter": 0,
        "validated_media_cache": {},
        "last_submission_signature": None,
        "last_risk_signature": None,
        "cached_protection_plan": None,
        "cached_protection_plan_key": None,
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


def _invalidate_derived_outputs() -> None:
    """Clear derived cached plans, drafts, and signatures when underlying analysis changes."""
    st.session_state["last_risk_signature"] = None
    st.session_state["cached_protection_plan"] = None
    st.session_state["cached_protection_plan_key"] = None
    st.session_state["complaint_txt"] = None
    st.session_state["complaint_json"] = None
    st.session_state["complaint_inputs"] = None
    st.session_state["family_warning_text"] = None


def _clear_session() -> None:
    """Clear all user inputs, uploaded media caches, assessments, and derived drafts from memory."""
    st.session_state["message_input"] = ""
    st.session_state["last_analyzed_text"] = ""
    st.session_state["selected_demo"] = "None (Paste my own message)"
    st.session_state["demo_screenshot"] = None
    st.session_state["uploader_reset_counter"] = int(st.session_state.get("uploader_reset_counter", 0)) + 1

    media_cache = st.session_state.get("validated_media_cache")
    if isinstance(media_cache, dict):
        media_cache.clear()
    else:
        st.session_state["validated_media_cache"] = {}

    st.session_state["last_submission_signature"] = None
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
    st.session_state["family_warning_language"] = OutputLanguage.ENGLISH.value
    _invalidate_derived_outputs()

    for cg_key in (*_COMPLAINT_INPUT_KEYS, "complaint_preview_area", "family_warning_preview"):
        if cg_key in st.session_state:
            st.session_state[cg_key] = ""


def _apply_demo_selection() -> None:
    """Populate message input and channel from the selected synthetic demo scenario."""
    choice = st.session_state.get("selected_demo", "")
    for scenario in SYNTHETIC_DEMO_SCENARIOS:
        if scenario.title == choice:
            st.session_state["message_input"] = scenario.message
            st.session_state["selected_channel"] = scenario.channel.value
            st.session_state["last_submission_signature"] = None
            st.session_state["assessment_result"] = None
            st.session_state["local_fallback_flags"] = []
            st.session_state["local_fallback_urls"] = []
            st.session_state["last_error"] = None
            st.session_state["redaction_notice"] = None
            _invalidate_derived_outputs()
            return


def _load_demo_screenshot() -> None:
    """Attach the cached synthetic WhatsApp KYC phishing demo screenshot."""
    st.session_state["demo_screenshot"] = generate_synthetic_demo_screenshot()
    st.session_state["last_submission_signature"] = None
    st.session_state["assessment_result"] = None
    st.session_state["last_error"] = None
    _invalidate_derived_outputs()


def _remove_demo_screenshot() -> None:
    """Detach the synthetic demo screenshot from the current session."""
    st.session_state["demo_screenshot"] = None
    st.session_state["last_submission_signature"] = None


def _mask_sensitive_numbers() -> None:
    """Locally redact common Aadhaar, card, PAN, OTP, and email patterns in text."""
    current = st.session_state.get("message_input", "")
    if not current.strip():
        st.session_state["redaction_notice"] = "Nothing to mask yet — paste a message first."
        return
    masked, applied = redact_sensitive_patterns(current)
    st.session_state["message_input"] = masked
    st.session_state["redaction_notice"] = (
        "Masked locally before sending: " + ", ".join(applied) + "."
        if applied
        else (
            "No common Aadhaar/card/account/PAN/OTP/email patterns detected. "
            "Please manually remove your name, phone number, or bank details if present."
        )
    )


def _reevaluate_with_confirmed_evidence() -> None:
    """Re-score deterministically only when confirmed or edited evidence actually changed."""
    current_result: RiskAssessmentResult | None = st.session_state.get("assessment_result")
    if current_result is None:
        return
    raw_text = str(st.session_state.get("last_analyzed_text", ""))
    conf_ss = str(st.session_state.get("confirmed_screenshot_text", ""))
    conf_au = str(st.session_state.get("confirmed_audio_transcript", ""))
    ss_ok = bool(st.session_state.get("screenshot_confirmed", False))
    au_ok = bool(st.session_state.get("audio_confirmed", False))

    new_sig = _compute_risk_signature(raw_text, current_result.assessment, conf_ss, conf_au, ss_ok, au_ok)
    if new_sig == st.session_state.get("last_risk_signature"):
        return

    st.session_state["assessment_result"] = assess_risk(
        raw_text,
        current_result.assessment,
        confirmed_screenshot_text=conf_ss,
        confirmed_audio_transcript=conf_au,
        screenshot_confirmed=ss_ok,
        audio_confirmed=au_ok,
    )
    st.session_state["last_risk_signature"] = new_sig
    st.session_state["cached_protection_plan"] = None
    st.session_state["cached_protection_plan_key"] = None


def _get_session_media_cache() -> dict[str, MediaAttachment]:
    """Return the current user session's validated media dictionary."""
    session_cache = st.session_state.get("validated_media_cache")
    if not isinstance(session_cache, dict):
        session_cache = {}
        st.session_state["validated_media_cache"] = session_cache
    return session_cache


def _validate_upload_cached(
    file_obj: Any,
    kind: str,
    source_label: str,
    session_cache: dict[str, MediaAttachment],
    active_keys: set[str],
) -> MediaAttachment:
    """Validate an uploaded image or audio once per session and reuse across widget reruns."""
    name = (getattr(file_obj, "name", None) or f"{source_label}.wav").strip()
    getbuffer = getattr(file_obj, "getbuffer", None)
    if callable(getbuffer):
        buf = getbuffer()
        digest = hashlib.blake2b(buf, digest_size=16).hexdigest()
        size = len(buf)
        raw_fallback = b""
    else:
        buf = None
        raw_fallback = file_obj.getvalue()
        digest = hashlib.blake2b(raw_fallback, digest_size=16).hexdigest()
        size = len(raw_fallback)

    cache_key = f"{kind}:{source_label}:{name}:{size}:{digest}"
    active_keys.add(cache_key)
    cached = session_cache.get(cache_key)
    if cached is not None:
        return cached

    raw_bytes = bytes(buf) if buf is not None else raw_fallback
    attachment = (
        validate_image_attachment(name, raw_bytes)
        if kind == "image"
        else validate_audio_attachment(name, raw_bytes, source_label=source_label)
    )
    session_cache[cache_key] = attachment
    return attachment


def _collect_validated_media(
    uploaded_images: list[Any],
    demo_screenshot: MediaAttachment | None,
    mic_audio: Any | None,
    uploaded_audio: Any | None,
) -> tuple[list[MediaAttachment], list[MediaAttachment], list[str], tuple[str, ...]]:
    """Collect validated media using session-only cache, evicting removed/replaced uploads."""
    valid_images: list[MediaAttachment] = []
    valid_audios: list[MediaAttachment] = []
    errors: list[str] = []
    active_keys: set[str] = set()
    ordered_keys: list[str] = []
    session_cache = _get_session_media_cache()

    if demo_screenshot is not None:
        valid_images.append(demo_screenshot)
        ordered_keys.append(f"demo:{demo_screenshot.size_bytes}")

    if len(uploaded_images) + len(valid_images) > MAX_IMAGES_COUNT:
        errors.append(f"Too many screenshots attached. Maximum allowed is {MAX_IMAGES_COUNT} images.")

    for img_file in uploaded_images[: MAX_IMAGES_COUNT - len(valid_images)]:
        try:
            att = _validate_upload_cached(img_file, "image", "screenshot", session_cache, active_keys)
            valid_images.append(att)
            ordered_keys.append(f"img:{att.filename}:{att.size_bytes}")
        except GeminiInputError as exc:
            errors.append(str(exc))

    for aud_obj, label in ((mic_audio, "microphone"), (uploaded_audio, "uploaded_audio")):
        if aud_obj is None:
            continue
        try:
            att = _validate_upload_cached(aud_obj, "audio", label, session_cache, active_keys)
            valid_audios.append(att)
            ordered_keys.append(f"aud:{label}:{att.filename}:{att.size_bytes}")
        except GeminiInputError as exc:
            errors.append(str(exc))

    for stale_key in [k for k in session_cache if k not in active_keys]:
        del session_cache[stale_key]

    return valid_images, valid_audios, errors, tuple(ordered_keys)


def _current_exposure_state() -> UserExposureState:
    """Build UserExposureState from current session checkboxes."""
    return UserExposureState(
        clicked_link=bool(st.session_state.get("exp_clicked_link", False)),
        installed_app=bool(st.session_state.get("exp_installed_app", False)),
        shared_sensitive_info=bool(st.session_state.get("exp_shared_info", False)),
        transferred_money=bool(st.session_state.get("exp_transferred_money", False)),
        experiencing_coercion=bool(st.session_state.get("exp_experiencing_coercion", False)),
    )


def _get_or_build_protection_plan(
    exposure: UserExposureState,
    result: RiskAssessmentResult | None,
) -> ProtectionPlan:
    """Reuse current session's ProtectionPlan when exposure and assessment are unchanged."""
    plan_key = (
        exposure.clicked_link,
        exposure.installed_app,
        exposure.shared_sensitive_info,
        exposure.transferred_money,
        exposure.experiencing_coercion,
        id(result) if result is not None else None,
        result.risk_score if result is not None else None,
        result.assessment.suspected_category.value if result is not None else None,
    )
    if (
        plan_key == st.session_state.get("cached_protection_plan_key")
        and st.session_state.get("cached_protection_plan") is not None
    ):
        return st.session_state["cached_protection_plan"]

    plan = build_protection_plan(exposure=exposure, assessment_result=result)
    st.session_state["cached_protection_plan_key"] = plan_key
    st.session_state["cached_protection_plan"] = plan
    return plan


def _handle_analysis_submission(
    raw_text: str,
    valid_images: list[MediaAttachment],
    valid_audios: list[MediaAttachment],
    media_errors: list[str],
    media_keys: tuple[str, ...],
) -> None:
    """Execute analysis on user click, skipping duplicate unchanged Gemini requests."""
    st.session_state["last_error"] = None
    _invalidate_derived_outputs()

    if media_errors:
        st.session_state["assessment_result"] = None
        st.session_state["last_error"] = "Please fix or remove the invalid media file(s) shown above before analyzing."
        return

    if not raw_text and not valid_images and not valid_audios:
        st.session_state["assessment_result"] = None
        st.session_state["local_fallback_flags"] = []
        st.session_state["local_fallback_urls"] = []
        st.session_state["last_error"] = "Please paste a message, upload a screenshot, or record/upload audio before analyzing."
        return

    channel = MessageChannel(st.session_state["selected_channel"])
    out_lang = OutputLanguage(st.session_state["output_language"])
    submission_sig = (channel.value, out_lang.value, raw_text, media_keys)

    existing_result: RiskAssessmentResult | None = st.session_state.get("assessment_result")
    if existing_result is not None and submission_sig == st.session_state.get("last_submission_signature"):
        st.session_state["last_risk_signature"] = _compute_risk_signature(
            raw_text,
            existing_result.assessment,
            str(st.session_state.get("confirmed_screenshot_text", "")),
            str(st.session_state.get("confirmed_audio_transcript", "")),
            bool(st.session_state.get("screenshot_confirmed", False)),
            bool(st.session_state.get("audio_confirmed", False)),
        )
        return

    try:
        with st.spinner("🔍 Analyzing with Gemini AI — please wait…"):
            gemini_assessment = analyze_suspicious_submission(
                message=raw_text,
                channel=channel,
                images=valid_images,
                audios=valid_audios,
                output_language=out_lang,
            )
        conf_ss = gemini_assessment.extracted_screenshot_text or ""
        conf_au = gemini_assessment.audio_transcript or ""
        ss_conf = not bool(conf_ss or gemini_assessment.screenshot_visual_observations)
        au_conf = not bool(conf_au or gemini_assessment.unclear_speech_flags)

        st.session_state["last_analyzed_text"] = raw_text
        st.session_state["confirmed_screenshot_text"] = conf_ss
        st.session_state["confirmed_audio_transcript"] = conf_au
        st.session_state["screenshot_confirmed"] = ss_conf
        st.session_state["audio_confirmed"] = au_conf
        st.session_state["assessment_result"] = assess_risk(
            raw_text,
            gemini_assessment,
            screenshot_confirmed=ss_conf,
            audio_confirmed=au_conf,
        )
        st.session_state["last_submission_signature"] = submission_sig
        st.session_state["last_risk_signature"] = _compute_risk_signature(
            raw_text, gemini_assessment, conf_ss, conf_au, ss_conf, au_conf
        )
        st.session_state["local_fallback_flags"] = []
        st.session_state["local_fallback_urls"] = []
    except (GeminiInputError, GeminiConfigError, GeminiNetworkError, GeminiResponseError) as exc:
        local_urls = inspect_urls_in_text(raw_text) if raw_text else []
        local_flags = detect_deterministic_flags(raw_text, precomputed_urls=local_urls) if raw_text else []
        st.session_state["assessment_result"] = None
        st.session_state["last_submission_signature"] = None
        st.session_state["local_fallback_flags"] = local_flags
        st.session_state["local_fallback_urls"] = local_urls
        st.session_state["last_error"] = str(exc)


def _generate_complaint_drafts(result: RiskAssessmentResult) -> None:
    """Build TXT and JSON complaint drafts from current session inputs."""
    channel = MessageChannel(st.session_state.get("selected_channel", MessageChannel.OTHER.value))
    ss_ok = bool(st.session_state.get("screenshot_confirmed", False))
    au_ok = bool(st.session_state.get("audio_confirmed", False))
    conf_ss = str(st.session_state.get("confirmed_screenshot_text", "")) if ss_ok else None
    conf_au = str(st.session_state.get("confirmed_audio_transcript", "")) if au_ok else None
    exposure = _current_exposure_state()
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
    shared_missing = _build_missing_info_list(result, inputs, ss_ok, au_ok)
    st.session_state["complaint_inputs"] = inputs
    st.session_state["complaint_txt"] = generate_complaint_txt(
        result,
        exposure,
        inputs,
        screenshot_confirmed=ss_ok,
        audio_confirmed=au_ok,
        channel=channel,
        confirmed_screenshot_text=conf_ss,
        confirmed_audio_transcript=conf_au,
        precomputed_missing=shared_missing,
    )
    st.session_state["complaint_json"] = generate_complaint_json(
        result,
        exposure,
        inputs,
        screenshot_confirmed=ss_ok,
        audio_confirmed=au_ok,
        channel=channel,
        confirmed_screenshot_text=conf_ss,
        confirmed_audio_transcript=conf_au,
        precomputed_missing=shared_missing,
    )


def _render_input_controls() -> tuple[list[Any], Any | None, Any | None]:
    """Render Step 1 multimodal input tabs and return uploaded file handles."""
    simple = bool(st.session_state.get("simple_mode", False))
    st.markdown(f"<h2 style='color:{C_EMERALD};margin-bottom:4px'>📨 Step 1 — Submit for Analysis</h2>", unsafe_allow_html=True)

    with st.expander("🔒 Privacy & Media Notice — Read Before Submitting", expanded=False):
        st.warning(
            "**Before submitting text, screenshots, or recordings:**  \n"
            "• **Crop or redact** real passwords, OTPs, UPI/ATM PINs, CVVs, bank account/card "
            "numbers, Aadhaar/PAN cards, and unnecessary personal details.  \n"
            "• Submitted content is processed by the external **Google Gemini API** and is "
            "**never saved to disk or GitHub** by ScamSaathi AI.  \n"
            "• Use the **Mask Sensitive Numbers** button in the text tab to redact common patterns."
        )

    ctrl1, ctrl2, ctrl3 = st.columns([1, 1, 2])
    with ctrl1:
        st.selectbox("📡 Channel received", options=[c.value for c in MessageChannel], key="selected_channel")
    with ctrl2:
        st.selectbox("🌐 Explanation language", options=[lang.value for lang in OutputLanguage], key="output_language")
    with ctrl3:
        demo_options = ["None (Paste my own message)", *(s.title for s in SYNTHETIC_DEMO_SCENARIOS)]
        st.selectbox("🧪 Or try a Synthetic Demo", options=demo_options, key="selected_demo", on_change=_apply_demo_selection)

    reset_idx = int(st.session_state.get("uploader_reset_counter", 0))
    tab_text, tab_img, tab_audio = st.tabs(["📝  Paste Text", "🖼️  Upload Screenshots", "🎙️  Voice / Audio"])

    with tab_text:
        hint_size = "1.05rem" if simple else "0.88rem"
        st.markdown(
            f"<p style='color:{C_MUTED};font-size:{hint_size};margin-bottom:6px'>"
            "Paste the suspicious SMS, WhatsApp, email or call description below. "
            "Supports English, Hindi, Marathi and Hinglish.</p>",
            unsafe_allow_html=True,
        )
        st.text_area(
            "Suspicious message",
            key="message_input",
            height=220 if simple else 175,
            placeholder="Paste the suspicious message here…\nYou can analyze text alone, screenshots alone, audio alone, or combine them.",
            label_visibility="collapsed",
        )
        if st.session_state.get("redaction_notice"):
            st.caption(st.session_state["redaction_notice"])
        st.button("🔒 Mask Sensitive Numbers Locally", on_click=_mask_sensitive_numbers)

    with tab_img:
        st.caption(f"PNG, JPG, JPEG — max {MAX_IMAGES_COUNT} images, 5 MB each. ScamSaathi AI never opens links or executes QR codes.")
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
            f"Record your voice or upload a WAV/MP3 file (max 10 MB, max {int(MAX_AUDIO_DURATION_SECONDS)} seconds). "
            "English, Hindi, Marathi, or Hinglish."
        )
        a1, a2 = st.columns(2)
        with a1:
            mic_audio = st.audio_input("🎤 Record voice description", sample_rate=16000, key=f"mic_audio_{reset_idx}")
        with a2:
            uploaded_audio = st.file_uploader(
                "Or upload audio file (WAV / MP3)",
                type=["wav", "mp3"],
                accept_multiple_files=False,
                key=f"audio_uploader_{reset_idx}",
            )

    return uploaded_images or [], mic_audio, uploaded_audio


def main() -> None:
    """Main Streamlit entry point."""
    _init_session_state()
    st.html(APP_CSS)

    configured, model_info = is_gemini_configured()
    render_sidebar(configured, model_info, load_trusted_sources(), MAX_IMAGES_COUNT, MAX_AUDIO_DURATION_SECONDS)
    render_header(OFFICIAL_HELPLINE, OFFICIAL_PORTAL_URL)
    st.divider()

    uploaded_images, mic_audio, uploaded_audio = _render_input_controls()
    demo_shot: MediaAttachment | None = st.session_state.get("demo_screenshot")
    valid_images, valid_audios, media_errors, media_keys = _collect_validated_media(
        uploaded_images=uploaded_images,
        demo_screenshot=demo_shot,
        mic_audio=mic_audio,
        uploaded_audio=uploaded_audio,
    )

    render_media_previews(valid_images, valid_audios)
    for err in media_errors:
        st.error(err)

    raw_text = (st.session_state.get("message_input") or "").strip()
    parts = [
        *( [f"📝 Text ({len(raw_text)} chars)"] if raw_text else [] ),
        *( [f"🖼️ {len(valid_images)} screenshot(s)"] if valid_images else [] ),
        *( [f"🎙️ {len(valid_audios)} audio clip(s)"] if valid_audios else [] ),
    ]
    st.markdown(
        f"<p style='color:{C_MUTED};font-size:0.88rem;margin:8px 0'>Ready to analyze: "
        f"<strong style='color:{C_TEXT}'>{'  ·  '.join(parts) if parts else 'Nothing added yet'}</strong></p>",
        unsafe_allow_html=True,
    )

    btn_col, clr_col = st.columns([4, 1])
    with btn_col:
        analyze_clicked = st.button("🔍  Analyze Submitted Evidence", type="primary", width="stretch")
    with clr_col:
        st.button("🗑️ Clear", on_click=_clear_session, width="stretch")

    if analyze_clicked:
        _handle_analysis_submission(raw_text, valid_images, valid_audios, media_errors, media_keys)

    if st.session_state.get("last_error"):
        st.error(st.session_state["last_error"])
        fallback_flags: list[str] = st.session_state.get("local_fallback_flags") or []
        fallback_urls: list[URLInspectionResult] = st.session_state.get("local_fallback_urls") or []
        if fallback_flags or fallback_urls:
            st.warning("**⚡ Offline Deterministic Red-Flag Check:** Even though AI analysis could not run, the local rule engine observed:")
            for flag in fallback_flags:
                st.markdown(f"- {sanitize_untrusted_text(flag)}")
            if fallback_urls:
                render_url_inspections(fallback_urls)

    simple = bool(st.session_state.get("simple_mode", False))
    result: RiskAssessmentResult | None = st.session_state.get("assessment_result")
    if result is not None:
        st.divider()
        st.markdown(f"<h2 style='color:{C_EMERALD};margin-bottom:4px'>📊 Risk Assessment Dashboard</h2>", unsafe_allow_html=True)
        render_risk_banner(result)
        render_assessment_details(result, simple, _reevaluate_with_confirmed_evidence)

    st.divider()
    st.markdown(f"<h2 style='color:{C_EMERALD};margin-bottom:4px'>🧭 Step 2 — What Has Happened?</h2>", unsafe_allow_html=True)
    st.warning("⚠️ **Safety Reminder:** Never type your OTP, UPI PIN, ATM PIN, CVV, or full bank account number anywhere on this page. Only tick the situations that apply to you.")
    c1, c2 = st.columns(2)
    with c1, st.container(border=True):
        st.checkbox("🔗 I clicked a link in the message or screenshot", key="exp_clicked_link")
        st.checkbox("🔑 I entered or shared sensitive info (OTP, PIN, password, card/bank details)", key="exp_shared_info")
        st.checkbox("📱 I installed a suspicious or remote-access app (AnyDesk, TeamViewer, .apk)", key="exp_installed_app")
    with c2, st.container(border=True):
        st.checkbox("💸 I transferred money or approved a UPI / QR payment", key="exp_transferred_money")
        st.checkbox("😰 I am experiencing coercion, arrest threats, or pressure to keep this secret", key="exp_experiencing_coercion")

    plan = _get_or_build_protection_plan(_current_exposure_state(), result)
    render_protection_plan_section(plan, simple, OFFICIAL_HELPLINE)

    if result is not None:
        render_complaint_form_and_preview(OFFICIAL_HELPLINE, OFFICIAL_PORTAL_URL, lambda: _generate_complaint_drafts(result))
        render_family_protection_section(
            lambda lang: st.session_state.__setitem__(
                "family_warning_text",
                generate_family_warning(result, language=lang, claimed_organization=result.assessment.claimed_organization),
            )
        )


if __name__ == "__main__":
    main()
