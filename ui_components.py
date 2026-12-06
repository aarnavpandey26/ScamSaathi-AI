"""Reusable Streamlit presentation components for ScamSaathi AI."""

from __future__ import annotations

from collections.abc import Callable, Mapping

import streamlit as st

from schemas import (
    MediaAttachment,
    OutputLanguage,
    ProtectionPlan,
    RiskAssessmentResult,
    TrustedSourceRef,
    URLInspectionResult,
)
from ui_styles import (
    C_AMBER,
    C_BANNER_SUB,
    C_BORDER,
    C_CARD,
    C_EMERALD,
    C_MUTED,
    C_TEXT,
    PRIORITY_BADGE,
    SOURCE_BADGE,
    html_escape,
    risk_icon,
    sanitize_untrusted_text,
    score_color,
)


def render_sidebar(
    gemini_configured: bool,
    model_info: str,
    trusted_sources: Mapping[str, TrustedSourceRef],
    max_images_count: int,
    max_audio_seconds: float,
) -> None:
    """Render sidebar with Gemini status, Simple Mode toggle, privacy rules, and official links."""
    with st.sidebar:
        st.markdown(
            f"<h2 style='color:{C_EMERALD};margin-bottom:0'>🛡️ ScamSaathi AI</h2>"
            f"<p style='color:{C_MUTED};font-size:0.82rem;margin-top:4px'>Powered by Google Gemini</p>",
            unsafe_allow_html=True,
        )
        if gemini_configured:
            st.markdown(
                f"<span style='background:#064E3B;color:{C_BANNER_SUB};padding:4px 10px;"
                "border-radius:999px;font-size:0.8rem;font-weight:600'>"
                f"✅ Gemini Ready · {html_escape(model_info)}</span>",
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                f"<span style='background:#451A03;color:{C_AMBER};padding:4px 10px;"
                "border-radius:999px;font-size:0.8rem;font-weight:600'>"
                "⚠️ Gemini not configured</span>",
                unsafe_allow_html=True,
            )
            st.caption("Local red-flag checks and emergency guidance remain available.")

        st.divider()
        st.toggle("🔡 Simple Mode (larger text)", key="simple_mode")
        st.caption("Simple Mode shows essential information in larger text — suitable for senior users.")

        st.divider()
        st.markdown("**How ScamSaathi Helps**")
        st.markdown(
            "Submit suspicious **text messages**, **screenshots** (PNG/JPG), "
            "or **voice recordings** (WAV/MP3) in **English, Hindi, Marathi, or Hinglish** "
            "— alone or together."
        )

        st.divider()
        st.markdown("**🔒 Privacy & Safety**")
        for item in (
            "In-memory only — nothing saved to disk or GitHub",
            "Text and media are sent to Google Gemini for AI analysis",
            "Crop or redact OTPs, PINs, Aadhaar, and bank numbers first",
            "Suspicious links and QR codes are never visited or opened",
            "Rule-based scoring validates AI evidence against your input",
        ):
            st.markdown(
                f"<span style='color:{C_MUTED};font-size:0.86rem'>• {html_escape(item)}</span>",
                unsafe_allow_html=True,
            )

        st.divider()
        st.markdown("**📐 Media Limits**")
        st.markdown(
            f"<span style='color:{C_MUTED};font-size:0.86rem'>"
            f"Screenshots: PNG/JPG, up to {max_images_count} files, 5 MB each<br>"
            f"Audio: WAV/MP3, max 10 MB, max {int(max_audio_seconds)}s</span>",
            unsafe_allow_html=True,
        )

        st.divider()
        st.markdown("**🏛️ Official Trusted Resources (India)**")
        for src in trusted_sources.values():
            if src.kind == "helpline":
                st.markdown(
                    f"<span style='color:{C_MUTED};font-size:0.86rem'>"
                    f"📞 <b style='color:{C_TEXT}'>{html_escape(src.name)}</b>: "
                    f"<code style='color:{C_EMERALD}'>{html_escape(src.value)}</code></span>",
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(
                    f"<span style='color:{C_MUTED};font-size:0.86rem'>"
                    f"🔗 <a href='{html_escape(src.value)}' target='_blank' rel='noopener noreferrer' "
                    f"style='color:{C_EMERALD};text-decoration:underline'>{html_escape(src.name)}</a></span>",
                    unsafe_allow_html=True,
                )


def render_header(official_helpline: str, official_portal_url: str) -> None:
    """Render application header and persistent 1930 / cybercrime.gov.in emergency banner."""
    st.markdown(
        "<div style='display:flex;align-items:center;gap:14px;margin-bottom:4px'>"
        "<span style='font-size:2.6rem'>🛡️</span><div>"
        f"<h1 style='margin:0;color:{C_TEXT}'>ScamSaathi AI</h1>"
        f"<p style='margin:0;color:{C_MUTED};font-size:0.95rem'>"
        "From suspicious messages to immediate protective action &nbsp;·&nbsp; "
        f"<span style='color:{C_EMERALD}'>Powered by Google Gemini</span></p></div></div>",
        unsafe_allow_html=True,
    )
    st.divider()
    col_help, col_portal = st.columns([3, 2])
    with col_help:
        st.error(
            "🚨 **Lost money or shared banking details?**  \n"
            f"Call India's Official National Cyber Crime Helpline **{official_helpline}** "
            "immediately (24x7).  \n"
            "Also contact your bank using the official number on the back of your card."
        )
    with col_portal:
        st.markdown(
            f"<div style='background:{C_CARD};border:1px solid {C_BORDER};"
            "border-radius:12px;padding:16px 20px'>"
            f"<p style='color:{C_MUTED};font-size:0.8rem;margin:0 0 8px'>OFFICIAL PORTAL</p>"
            f"<p style='color:{C_TEXT};font-weight:700;font-size:1rem;margin:0 0 12px'>"
            "🌐 National Cyber Crime Reporting</p></div>",
            unsafe_allow_html=True,
        )
        st.link_button("Report at cybercrime.gov.in →", official_portal_url, width="stretch")


def render_media_previews(
    valid_images: list[MediaAttachment],
    valid_audios: list[MediaAttachment],
) -> None:
    """Render in-memory screenshot thumbnails and audio players."""
    if valid_images:
        st.markdown("**🖼️ Screenshot Preview** (Crop/redact sensitive info before analyzing)")
        img_cols = st.columns(min(len(valid_images), 3))
        for col, img in zip(img_cols, valid_images, strict=False):
            with col:
                st.image(
                    img.data,
                    caption=f"{img.filename} ({img.size_bytes / 1024:.0f} KB)",
                    width="stretch",
                )

    if valid_audios:
        st.markdown("**🎙️ Audio Preview**")
        for aud in valid_audios:
            dur_str = f"{aud.duration_seconds:.1f}s" if aud.duration_seconds else "unknown duration"
            st.caption(f"{aud.filename} ({aud.source_label}, {dur_str})")
            st.audio(aud.data, format=aud.mime_type)


def render_risk_banner(result: RiskAssessmentResult) -> None:
    """Render accessible score gauge, insufficient-evidence warning, and non-proof notice."""
    score = result.risk_score
    level = result.risk_level
    color = score_color(score)
    icon = risk_icon(level)
    st.markdown(
        f"<div style='background:{C_CARD};border:1px solid {C_BORDER};border-radius:14px;padding:20px 24px;margin-bottom:16px'>"
        "<div style='display:flex;justify-content:space-between;align-items:baseline'>"
        f"<span style='color:{C_MUTED};font-size:0.8rem;text-transform:uppercase;letter-spacing:1px;font-weight:600'>HEURISTIC WARNING SCORE</span>"
        f"<span style='font-size:2.4rem;font-weight:800;color:{color}'>{score}<span style='font-size:1.2rem;color:{C_MUTED}'>/100</span></span>"
        "</div>"
        f"<div class='score-bar-wrap' role='progressbar' aria-valuenow='{score}' aria-valuemin='0' aria-valuemax='100' aria-label='Heuristic warning score'>"
        f"<div class='score-bar-fill' style='width:{score}%;background:{color}'></div></div>"
        "<div style='display:flex;align-items:center;gap:8px;margin-top:8px'>"
        f"<span style='font-size:1.4rem'>{html_escape(icon)}</span>"
        f"<span style='font-size:1.15rem;font-weight:700;color:{color}'>{html_escape(level)}</span></div>"
        f"<p style='color:{C_MUTED};font-size:0.8rem;margin:6px 0 0'>"
        "Rule-based warning indicators only — NOT a verified fraud probability</p></div>",
        unsafe_allow_html=True,
    )
    if result.insufficient_evidence:
        st.warning(
            f"⚠️ **Insufficient Evidence:** {result.insufficient_evidence_reason or ''}  \n"
            "Always verify independently through official channels before trusting or acting."
        )
    st.info(result.distinction_notice)


def render_url_inspections(inspections: list[URLInspectionResult]) -> None:
    """Render offline structural URL analysis cards with defanged URLs."""
    st.markdown(
        "<h3 style='margin-top:20px'>🔗 Offline URL Structural Inspection</h3>",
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
                    st.markdown(
                        f"<span style='color:{C_AMBER}'>⚠️ {html_escape(flag)}</span>",
                        unsafe_allow_html=True,
                    )
            else:
                st.caption("No structural anomalies — but never open unverified links.")


def _render_list_items(title: str, items: list[str], empty_msg: str) -> None:
    st.markdown(f"**{title}**")
    if items:
        for item in items:
            st.markdown(f"- {sanitize_untrusted_text(item)}")
    else:
        st.caption(empty_msg)


def _render_score_breakdown(result: RiskAssessmentResult) -> None:
    st.markdown(
        "<h3 style='margin-top:20px'>📊 Transparent Risk Score Breakdown</h3>",
        unsafe_allow_html=True,
    )
    basis_map = {
        "both": "Deterministic rule + Verified AI evidence",
        "deterministic_text": "Deterministic rule",
        "validated_gemini_evidence": "Verified AI evidence",
    }
    if result.triggered_indicators:
        for item in result.triggered_indicators:
            basis = basis_map.get(item.source_basis, item.source_basis)
            color = score_color(item.weight)
            st.markdown(
                f"<div style='background:{C_CARD};border:1px solid {C_BORDER};border-radius:10px;padding:12px 16px;margin-bottom:8px'>"
                "<div style='display:flex;justify-content:space-between;align-items:center'>"
                f"<span style='color:{C_TEXT};font-weight:600'>{html_escape(item.label)}</span>"
                f"<span style='background:{color}22;color:{color};padding:3px 10px;border-radius:999px;font-size:0.85rem;font-weight:700'>+{item.weight} pts</span>"
                "</div>"
                f"<p style='color:{C_MUTED};font-size:0.82rem;margin:4px 0 2px'>{html_escape(basis)}</p>"
                f"<code style='font-size:0.82rem;color:{C_TEXT}'>{html_escape(sanitize_untrusted_text(item.evidence_excerpt[:160]))}</code></div>",
                unsafe_allow_html=True,
            )
    else:
        st.caption("No weighted indicators confirmed against the submitted input.")

    if result.negation_context_notes:
        with st.expander("🛡️ Protective Context Handled (Not Penalised)"):
            for note in result.negation_context_notes:
                st.markdown(f"- {sanitize_untrusted_text(note)}")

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
                    f"- **{sanitize_untrusted_text(rej.title)}** — unverified quote: "
                    f"`{sanitize_untrusted_text(rej.evidence_quote)}`"
                )


def _render_screenshot_confirmation_box(observations: list[str]) -> None:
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
        if observations:
            st.markdown("**Visual Warning Signs Observed by AI:**")
            for obs in observations:
                st.markdown(f"- {sanitize_untrusted_text(obs)}")


def _render_audio_confirmation_box(unclear_flags: list[str]) -> None:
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
        if unclear_flags:
            st.warning("**Unclear or Muffled Speech Flagged:**")
            for flag in unclear_flags:
                st.markdown(f"- {sanitize_untrusted_text(flag)}")


def _render_multimodal_confirmation(
    result: RiskAssessmentResult,
    on_reevaluate: Callable[[], None],
) -> None:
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
        "<h3 style='margin-top:20px'>✅ Review & Confirm AI-Extracted Evidence</h3>",
        unsafe_allow_html=True,
    )
    st.warning(
        "**Unconfirmed Until Reviewed:** AI screenshot readings and audio transcripts may contain "
        "OCR or speech errors. Review, edit if needed, then confirm to update the risk score."
    )
    if has_ss:
        _render_screenshot_confirmation_box(a.screenshot_visual_observations)
    if has_au:
        _render_audio_confirmation_box(a.unclear_speech_flags)

    st.button(
        "🔄 Apply Confirmation / Corrections & Re-score",
        on_click=on_reevaluate,
        type="primary",
    )
    if a.contradictory_information:
        st.warning("**⚠️ Contradictory Information Detected:**")
        for item in a.contradictory_information:
            st.markdown(f"- {sanitize_untrusted_text(item)}")


def _render_verified_indicators_section(
    result: RiskAssessmentResult,
    simple: bool,
) -> None:
    st.markdown(
        "<h3 style='margin-top:20px'>🔍 Verified Suspicious Indicators</h3>",
        unsafe_allow_html=True,
    )
    if not result.validated_gemini_indicators:
        st.caption("No verified AI indicators matched the submitted input.")
        return

    sev_icon = {"high": "🔴", "medium": "🟠", "low": "🟡"}
    for idx, ind in enumerate(result.validated_gemini_indicators, 1):
        si = sev_icon.get(ind.severity, "⚪")
        src = SOURCE_BADGE.get(ind.source, ind.source)
        header = (
            f"{si} {sanitize_untrusted_text(ind.title)} "
            f"({sanitize_untrusted_text(ind.category)}) · {src}"
        )
        with st.expander(header, expanded=(idx <= 3)):
            clean_exp = sanitize_untrusted_text(ind.simple_explanation)
            if simple:
                st.markdown(
                    f"<p class='simple-mode-text'>{html_escape(clean_exp)}</p>",
                    unsafe_allow_html=True,
                )
            else:
                st.write(clean_exp)
            st.markdown("**Quoted evidence:**")
            st.code(sanitize_untrusted_text(ind.evidence_quote), language=None)


def _render_extracted_evidence_section(result: RiskAssessmentResult) -> None:
    a = result.assessment
    st.markdown(
        "<h3 style='margin-top:20px'>📋 Extracted Details & Evidence</h3>",
        unsafe_allow_html=True,
    )
    col_l, col_r = st.columns(2)
    with col_l, st.container(border=True):
        _render_list_items("🚨 Suspicious Requests", a.suspicious_requests, "None explicitly stated.")
        _render_list_items("💸 Payment Demands", a.payment_demands, "No direct payment demand extracted.")
    with col_r, st.container(border=True):
        _render_list_items("⏰ Urgency & Pressure Tactics", a.urgency_indicators, "None extracted.")
        _render_list_items("🎭 Impersonation Indicators", a.impersonation_indicators, "None extracted.")

    if result.deterministic_flags:
        with st.expander("🔧 Local Rule Engine Observations"):
            for flag in result.deterministic_flags:
                st.markdown(f"- {sanitize_untrusted_text(flag)}")

    with st.expander("📂 Evidence by Source & Uncertainties"):
        st.markdown("**Source-Tagged Evidence:**")
        if a.source_tagged_evidence:
            for ev in a.source_tagged_evidence:
                st.markdown(f"- **{SOURCE_BADGE.get(ev.source, ev.source)}:**")
                st.code(sanitize_untrusted_text(ev.detail), language=None)
        elif a.supporting_evidence:
            for snippet in a.supporting_evidence:
                st.code(sanitize_untrusted_text(snippet), language=None)
        else:
            st.caption("No evidence snippets listed.")

        _render_list_items(
            "What Cannot Be Verified From Submitted Inputs Alone:",
            a.missing_context_or_uncertainties,
            "Sender identity and external websites cannot be verified from submitted inputs alone.",
        )


def render_assessment_details(
    result: RiskAssessmentResult,
    simple: bool,
    on_reevaluate: Callable[[], None],
) -> None:
    """Render structured assessment metrics, breakdown, indicators, URLs, and evidence."""
    a = result.assessment
    m1, m2, m3, m4 = st.columns(4)
    with m1:
        st.metric("🎯 Suspected Category", a.suspected_category.value)
    with m2:
        st.metric("🌐 Detected Language", a.detected_language)
    with m3:
        st.metric("🏢 Claimed Organisation", a.claimed_organization or "None stated")
    with m4:
        sources_label = ", ".join(SOURCE_BADGE.get(s, s) for s in a.sources_analyzed) or "📝 Text"
        st.metric("📂 Sources Analyzed", sources_label)

    if a.secondary_categories:
        sec = ", ".join(c.value for c in a.secondary_categories)
        st.caption(f"Related patterns: {sec} · Explanation: {a.preferred_output_language}")
    else:
        st.caption(f"Explanation language: {a.preferred_output_language}")

    st.markdown("<h3 style='margin-top:20px'>💬 Plain-Language Summary</h3>", unsafe_allow_html=True)
    summary_cls = "simple-mode-text" if simple else ""
    st.markdown(
        f"<p class='{summary_cls}'>{html_escape(sanitize_untrusted_text(a.summary_plain_language))}</p>",
        unsafe_allow_html=True,
    )

    _render_score_breakdown(result)
    _render_multimodal_confirmation(result, on_reevaluate)
    _render_verified_indicators_section(result, simple)
    render_url_inspections(result.url_inspections)
    _render_extracted_evidence_section(result)


def render_protection_plan_section(
    plan: ProtectionPlan,
    simple: bool,
    official_helpline: str,
) -> None:
    """Render Step 3 trusted protective action plan, official sources, and incident notes."""
    st.markdown(
        f"<h2 style='color:{C_EMERALD};margin:24px 0 8px'>🛡️ Step 3 — Protective Action Plan</h2>",
        unsafe_allow_html=True,
    )
    if plan.emergency_level == "EMERGENCY_FINANCIAL_OR_REMOTE_ACCESS":
        st.error(f"🚨 **{plan.headline}**")
    elif plan.emergency_level == "HIGH_ALERT_EXPOSURE":
        st.warning(f"⚠️ **{plan.headline}**")
    else:
        st.success(f"🛡️ **{plan.headline}**")

    h1, h2 = st.columns(2)
    with h1:
        st.markdown(
            "<div style='background:#064E3B;border:1px solid #065F46;border-radius:12px;padding:16px 20px'>"
            f"<p style='color:{C_BANNER_SUB};font-size:0.78rem;margin:0 0 4px'>FINANCIAL FRAUD HELPLINE</p>"
            f"<p style='color:#FFFFFF;font-size:2rem;font-weight:800;margin:0'>📞 {plan.helpline_number}</p>"
            f"<p style='color:{C_BANNER_SUB};font-size:0.84rem;margin:6px 0 0'>"
            f"Available 24x7 across India. If money was sent, call your bank first (number on back of card), then call {official_helpline}.</p></div>",
            unsafe_allow_html=True,
        )
    with h2:
        st.markdown(
            f"<div style='background:{C_CARD};border:1px solid {C_BORDER};border-radius:12px;padding:16px 20px;margin-bottom:8px'>"
            f"<p style='color:{C_MUTED};font-size:0.78rem;margin:0 0 4px'>OFFICIAL PORTAL</p>"
            f"<p style='color:{C_TEXT};font-weight:700;margin:0 0 10px'>🌐 cybercrime.gov.in</p></div>",
            unsafe_allow_html=True,
        )
        st.link_button(f"File Complaint at {plan.portal_url} →", plan.portal_url, width="stretch")

    step_size = "1.1rem" if simple else "0.95rem"
    for action in plan.actions:
        icon, label, color = PRIORITY_BADGE.get(action.priority, ("🔵", action.priority, "#60A5FA"))
        with st.container(border=True):
            st.markdown(
                "<div style='display:flex;align-items:center;gap:10px;margin-bottom:8px'>"
                f"<span style='background:{color}22;color:{color};padding:3px 10px;border-radius:999px;font-size:0.82rem;font-weight:700'>{icon} {label}</span>"
                f"<span style='font-weight:700;font-size:1.0rem;color:{C_TEXT}'>{html_escape(action.title)}</span></div>",
                unsafe_allow_html=True,
            )
            for step in action.steps:
                st.markdown(
                    f"<p style='margin:4px 0;font-size:{step_size};color:{C_TEXT}'>• {html_escape(step)}</p>",
                    unsafe_allow_html=True,
                )
            if action.trusted_sources:
                src_links = [
                    f"{src.name}: `{src.value}`" if src.kind == "helpline" else f"[{src.name}]({src.value})"
                    for src in action.trusted_sources
                ]
                st.caption("Official Sources: " + " | ".join(src_links))

    with st.expander("🏛️ All Official Indian Cyber & RBI Resources", expanded=False):
        for src in plan.trusted_sources:
            if src.kind == "helpline":
                st.markdown(f"- **{src.name}:** `{src.value}` — {src.description}")
            else:
                st.markdown(f"- **[{src.name}]({src.value})** — {src.description}")

    rule_size = "1.1rem" if simple else "0.97rem"
    with st.expander("❌ What NOT to Do (Critical Rules)", expanded=True):
        for rule in plan.do_not_do:
            st.markdown(
                f"<p style='font-size:{rule_size};color:{C_TEXT}'>❌ {html_escape(rule)}</p>",
                unsafe_allow_html=True,
            )

    with st.expander("📝 Prepared Notes for Bank / 1930 / cybercrime.gov.in"):
        st.caption(
            "ScamSaathi AI never files complaints automatically. Use these notes as a "
            "checklist when speaking to your bank, calling 1930, or filing your report."
        )
        st.code(plan.incident_notes_template, language=None)


def render_complaint_form_and_preview(
    official_helpline: str,
    official_portal_url: str,
    on_generate: Callable[[], None],
) -> None:
    """Render batched st.form complaint inputs and TXT/JSON draft preview."""
    st.divider()
    st.markdown(
        f"<h2 style='color:{C_EMERALD};margin-bottom:4px'>📋 Cybercrime Complaint Draft</h2>",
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
        st.link_button("🌐 File Complaint at cybercrime.gov.in →", official_portal_url, width="stretch")
    with cp2:
        st.markdown(
            "<div style='background:#064E3B;border:1px solid #065F46;border-radius:10px;padding:12px 16px;text-align:center'>"
            f"<p style='margin:0;font-size:1.3rem;font-weight:800;color:#FFFFFF'>📞 {official_helpline}</p>"
            f"<p style='margin:0;font-size:0.8rem;color:{C_BANNER_SUB}'>Financial Cyber Fraud Helpline (24x7)</p></div>",
            unsafe_allow_html=True,
        )

    st.markdown(
        f"<p style='color:{C_MUTED};font-size:0.88rem;margin:12px 0 4px'>"
        "Only fill in what you actually know. ScamSaathi AI will NEVER invent amounts, "
        "dates, names, or reference numbers. Leave fields blank if unknown.</p>",
        unsafe_allow_html=True,
    )

    with st.form("complaint_draft_form", border=True):
        st.markdown("**📝 Enter Incident Details (Optional — Batched without page reloads)**")
        ci1, ci2 = st.columns(2)
        with ci1:
            st.text_input("Incident Date (e.g., 06 December 2026)", key="cg_incident_date", placeholder="Leave blank if unknown")
            st.text_input("Financial Loss in INR (if any)", key="cg_financial_loss", placeholder="e.g., 15000 — leave blank if nil or unknown")
            st.text_input("UPI Transaction ID / UTR Reference", key="cg_utr", placeholder="Leave blank if unavailable")
        with ci2:
            st.text_input("Incident Time (e.g., 3:45 PM)", key="cg_incident_time", placeholder="Leave blank if unknown")
            st.text_input("Bank or Payment Platform", key="cg_bank", placeholder="e.g., SBI, PhonePe — leave blank if unknown")
            st.text_input("Sender Phone / Email / UPI ID", key="cg_sender", placeholder="From the suspicious message — leave blank if unavailable")

        st.text_area("Additional actions you already took", key="cg_actions_taken", height=68, placeholder="e.g., called bank, changed password, uninstalled app…")
        st.text_area("Available evidence (describe)", key="cg_evidence", height=68, placeholder="e.g., screenshots saved, SMS received on number ending XXXX…")
        st.text_area("Any other incident details", key="cg_extra", height=68, placeholder="Anything else that may help the complaint…")
        if st.form_submit_button("📋 Generate Complaint Draft", type="primary"):
            on_generate()

    complaint_txt: str | None = st.session_state.get("complaint_txt")
    complaint_json: str | None = st.session_state.get("complaint_json")
    if complaint_txt:
        st.markdown("<h3>📄 Complaint Draft Preview (Editable)</h3>", unsafe_allow_html=True)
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
            st.download_button("⬇️ Download as TXT", data=edited_txt, file_name="scamsaathi_complaint_draft.txt", mime="text/plain")
        with dl2:
            st.download_button("⬇️ Download as JSON", data=(complaint_json or ""), file_name="scamsaathi_complaint_draft.json", mime="application/json")
        st.caption(f"⚠️ This draft has NOT been submitted. File at {official_portal_url} or call {official_helpline}.")


def render_family_protection_section(on_generate: Callable[[OutputLanguage], None]) -> None:
    """Render deterministic multilingual family warning selector and preview."""
    st.divider()
    st.markdown(
        f"<h2 style='color:{C_EMERALD};margin-bottom:4px'>👨‍👩‍👧 Family Protection Mode</h2>",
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
        index=lang_options.index(st.session_state.get("family_warning_language", OutputLanguage.ENGLISH.value)),
        key="family_lang_select",
    )
    st.session_state["family_warning_language"] = selected_lang_val

    if st.button("📢 Generate Family Warning Message", type="primary"):
        on_generate(OutputLanguage(selected_lang_val))

    warning_text: str | None = st.session_state.get("family_warning_text")
    if warning_text:
        st.markdown("<h3>💬 Family Warning Message (Editable & Copyable)</h3>", unsafe_allow_html=True)
        st.caption("Review and edit below. Do NOT include OTP, PIN, Aadhaar, or account numbers before sharing.")
        edited_warning = st.text_area(
            "Family warning",
            value=warning_text,
            height=320,
            key="family_warning_preview",
            label_visibility="collapsed",
        )
        st.download_button(
            "⬇️ Download Warning as TXT",
            data=edited_warning,
            file_name="scamsaathi_family_warning.txt",
            mime="text/plain",
        )
        st.caption(
            "No clickable links and no personal information. "
            "Copy and paste into WhatsApp, SMS, or a family group."
        )
