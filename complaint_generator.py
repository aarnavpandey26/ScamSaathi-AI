"""
Cybercrime complaint draft generator and family protection message builder for ScamSaathi AI.

All outputs are in-memory drafts only. Nothing is submitted, transmitted, or saved to disk.
No financial amounts, dates, names, or reference numbers are invented.
"""

from __future__ import annotations

import json
import textwrap
from datetime import datetime
from typing import Any

from actions import OFFICIAL_HELPLINE, OFFICIAL_PORTAL_URL
from schemas import (
    MessageChannel,
    OutputLanguage,
    RiskAssessmentResult,
    ScamCategory,
    UserExposureState,
)

_WRAP_70 = textwrap.TextWrapper(width=70)
_WRAP_66 = textwrap.TextWrapper(width=66)

# ---------------------------------------------------------------------------
# Pydantic-free dataclass for complaint inputs supplied by the user via the UI
# ---------------------------------------------------------------------------

class ComplaintUserInputs:
    """Optional incident details entered by the user during complaint drafting."""

    def __init__(
        self,
        incident_date: str = "",
        incident_time: str = "",
        financial_loss_inr: str = "",
        bank_name: str = "",
        utr_reference: str = "",
        sender_contact: str = "",
        additional_details: str = "",
        actions_already_taken: str = "",
        available_evidence: str = "",
    ) -> None:
        # Stored as plain strings; validation is left to the user (no fabrication).
        self.incident_date = incident_date.strip()
        self.incident_time = incident_time.strip()
        self.financial_loss_inr = financial_loss_inr.strip()
        self.bank_name = bank_name.strip()
        self.utr_reference = utr_reference.strip()
        self.sender_contact = sender_contact.strip()
        self.additional_details = additional_details.strip()
        self.actions_already_taken = actions_already_taken.strip()
        self.available_evidence = available_evidence.strip()


# ---------------------------------------------------------------------------
# Complaint draft builder
# ---------------------------------------------------------------------------

_SECTION_DIVIDER = "-" * 72

_CONFIRMATION_TAG = {
    True: "[USER-CONFIRMED]",
    False: "[AI-EXTRACTED — NOT YET CONFIRMED BY USER]",
}


def _safe(value: str | None, fallback: str = "Not specified") -> str:
    """Return value if non-empty, else fallback. Never invent data."""
    v = (value or "").strip()
    return v if v else fallback


def _exposure_summary(exposure: UserExposureState) -> str:
    flags: list[str] = []
    if exposure.clicked_link:
        flags.append("Clicked a link in the suspicious message")
    if exposure.installed_app:
        flags.append("Installed a suspicious or remote-access application")
    if exposure.shared_sensitive_info:
        flags.append("Entered or shared sensitive information (OTP / PIN / credentials)")
    if exposure.transferred_money:
        flags.append("Transferred money or approved a UPI/QR payment")
    if exposure.experiencing_coercion:
        flags.append("Experienced coercion, arrest threats, or pressure to keep the incident secret")
    return "\n".join(f"  - {f}" for f in flags) if flags else "  - Received suspicious message only (no further action taken)"


def _build_missing_info_list(
    result: RiskAssessmentResult,
    inputs: ComplaintUserInputs,
    screenshot_confirmed: bool,
    audio_confirmed: bool,
) -> list[str]:
    """Return items that could not be verified from submitted inputs."""
    a = result.assessment
    missing: list[str] = list(a.missing_context_or_uncertainties)

    required_fields = (
        (inputs.incident_date, "Exact date of the incident (not provided by user)."),
        (inputs.incident_time, "Exact time of the incident (not provided by user)."),
        (inputs.financial_loss_inr, "Financial loss amount in INR (not provided — do not assume)."),
        (inputs.utr_reference, "UPI transaction ID / UTR reference number (not provided)."),
        (inputs.sender_contact, "Sender phone number, WhatsApp number, email, or UPI ID."),
        (inputs.bank_name, "Name of the bank or payment platform involved."),
    )
    missing.extend(msg for val, msg in required_fields if not val)

    if "screenshot" in a.sources_analyzed and not screenshot_confirmed:
        missing.append("Screenshot text has not been confirmed by the user — treat as unverified.")
    if "audio" in a.sources_analyzed and not audio_confirmed:
        missing.append("Audio transcript has not been confirmed by the user — treat as unverified.")
    if a.contradictory_information:
        missing.extend(f"Contradiction detected: {c}" for c in a.contradictory_information)

    return missing


def _append_evidence_section(
    lines: list[str],
    result: RiskAssessmentResult,
    inputs: ComplaintUserInputs,
    screenshot_confirmed: bool,
    audio_confirmed: bool,
    confirmed_screenshot_text: str | None,
    confirmed_audio_transcript: str | None,
) -> None:
    """Append Section 6 (Available Evidence) to complaint draft lines."""
    a = result.assessment
    sources_text = ", ".join(a.sources_analyzed) if a.sources_analyzed else "text"
    lines.extend([_SECTION_DIVIDER, "", "SECTION 6 — AVAILABLE EVIDENCE", "", f"  Input modalities analyzed: {sources_text}", ""])

    if "screenshot" in a.sources_analyzed:
        ss_raw = confirmed_screenshot_text if confirmed_screenshot_text is not None else a.extracted_screenshot_text
        lines.append(f"  Screenshot text {_CONFIRMATION_TAG[screenshot_confirmed]}:")
        lines.extend(f"    {ln}" for ln in _safe(ss_raw, "No text could be extracted.").splitlines())
        lines.append("")

    if "audio" in a.sources_analyzed:
        au_raw = confirmed_audio_transcript if confirmed_audio_transcript is not None else a.audio_transcript
        lines.append(f"  Audio transcript {_CONFIRMATION_TAG[audio_confirmed]}:")
        lines.extend(f"    {ln}" for ln in _safe(au_raw, "No transcript available.").splitlines())
        lines.append("")

    if inputs.available_evidence:
        lines.append("  Other evidence described by user:")
        lines.extend(f"  {para}" for para in _WRAP_70.wrap(inputs.available_evidence))
        lines.append("")

    if result.triggered_indicators:
        lines.append("  Rule-based risk indicators confirmed against submitted input:")
        for ti in result.triggered_indicators:
            lines.append(f"    [{ti.weight} pts] {ti.label}")
            lines.append(f"      Evidence: {ti.evidence_excerpt[:120]}")
        lines.append("")


def generate_complaint_txt(
    result: RiskAssessmentResult,
    exposure: UserExposureState,
    inputs: ComplaintUserInputs,
    screenshot_confirmed: bool = False,
    audio_confirmed: bool = False,
    channel: MessageChannel = MessageChannel.OTHER,
    *,
    confirmed_screenshot_text: str | None = None,
    confirmed_audio_transcript: str | None = None,
    precomputed_missing: list[str] | None = None,
) -> str:
    """Build a plain-text complaint draft from verified inputs without inventing data."""
    a = result.assessment
    generated_at = datetime.now().strftime("%d %B %Y, %I:%M %p")

    lines: list[str] = [
        "CYBERCRIME COMPLAINT DRAFT",
        "Generated by ScamSaathi AI — FOR REVIEW ONLY",
        "",
        "⚠  IMPORTANT NOTICE:",
        "   This is a DRAFT only. It has NOT been officially submitted to any authority.",
        "   Review, correct, and supplement it before submitting at cybercrime.gov.in.",
        "   Remove any OTP, PIN, CVV, password, or Aadhaar number before sharing.",
        f"   Draft generated: {generated_at}",
        _SECTION_DIVIDER,
        "",
        "SECTION 1 — INCIDENT OVERVIEW",
        "",
        f"  Suspected Fraud Category : {a.suspected_category.value}",
        f"  Communication Channel    : {channel.value}",
        f"  Claimed Organization     : {_safe(a.claimed_organization)}",
        f"  Detected Language        : {a.detected_language}",
        f"  Heuristic Warning Score  : {result.risk_level} ({result.risk_score}/100)",
        "    (Rule-based warning indicators only — NOT a verified fraud probability)",
        "",
        "  Incident Date : " + _safe(inputs.incident_date, "NOT PROVIDED — please add"),
        "  Incident Time : " + _safe(inputs.incident_time, "NOT PROVIDED — please add"),
        "",
        _SECTION_DIVIDER,
        "",
        "SECTION 2 — FINANCIAL DETAILS",
        "",
        "  Financial Loss (INR) : " + _safe(inputs.financial_loss_inr, "NOT PROVIDED — do not assume any amount"),
        "  Bank / Platform      : " + _safe(inputs.bank_name, "NOT PROVIDED"),
        "  UTR / Transaction ID : " + _safe(inputs.utr_reference, "NOT PROVIDED"),
        "",
        _SECTION_DIVIDER,
        "",
        "SECTION 3 — SENDER INFORMATION",
        "",
        "  Sender Contact (phone / email / UPI ID) : " + _safe(inputs.sender_contact, "NOT PROVIDED"),
        "",
        _SECTION_DIVIDER,
        "",
        "SECTION 4 — INCIDENT DESCRIPTION",
        "",
    ]

    summary = _safe(a.summary_plain_language, "No summary available from AI analysis.")
    lines.extend(f"  {para}" for para in _WRAP_70.wrap(summary))
    lines.append("")

    if inputs.additional_details:
        lines.append("  Additional details provided by user:")
        lines.extend(f"  {para}" for para in _WRAP_70.wrap(inputs.additional_details))
        lines.append("")

    for heading, items in (
        ("Suspicious requests observed in the message:", a.suspicious_requests),
        ("Payment demands observed:", a.payment_demands),
        ("Suspicious links observed (defanged — do not visit):", result.defanged_links),
    ):
        if items:
            lines.append(f"  {heading}")
            lines.extend(f"    - {item}" for item in items)
            lines.append("")

    lines.extend([_SECTION_DIVIDER, "", "SECTION 5 — ACTIONS ALREADY TAKEN BY USER", "", _exposure_summary(exposure), ""])
    if inputs.actions_already_taken:
        lines.append("  Additional actions taken (as described by user):")
        lines.extend(f"  {para}" for para in _WRAP_70.wrap(inputs.actions_already_taken))
        lines.append("")

    _append_evidence_section(
        lines, result, inputs, screenshot_confirmed, audio_confirmed, confirmed_screenshot_text, confirmed_audio_transcript
    )

    lines.extend([
        _SECTION_DIVIDER,
        "",
        "SECTION 7 — MISSING OR UNCERTAIN INFORMATION",
        "",
        "  The following could NOT be verified from the submitted inputs alone.",
        "  Do NOT invent this information — gather it from your records before filing:",
        "",
    ])
    missing = (
        precomputed_missing
        if precomputed_missing is not None
        else _build_missing_info_list(result, inputs, screenshot_confirmed, audio_confirmed)
    )
    if missing:
        for item in missing:
            lines.extend(f"    - {para}" for para in _WRAP_66.wrap(item))
    else:
        lines.append("    None explicitly flagged.")
    lines.append("")

    lines.extend([
        _SECTION_DIVIDER,
        "",
        "SECTION 8 — HOW TO SUBMIT THIS COMPLAINT",
        "",
        f"  1. Report online : {OFFICIAL_PORTAL_URL}",
        f"  2. Financial fraud helpline : {OFFICIAL_HELPLINE} (24x7)",
        "  3. Contact your bank using the official number on the back of",
        "     your debit/credit card or bank passbook.",
        "  4. Visit your nearest police station with printed copies of",
        "     screenshots and transaction receipts.",
        "",
        "  REMINDER: ScamSaathi AI never files complaints automatically.",
        "  This draft has NOT been submitted anywhere.",
        _SECTION_DIVIDER,
    ])

    return "\n".join(lines)


def generate_complaint_json(
    result: RiskAssessmentResult,
    exposure: UserExposureState,
    inputs: ComplaintUserInputs,
    screenshot_confirmed: bool = False,
    audio_confirmed: bool = False,
    channel: MessageChannel = MessageChannel.OTHER,
    *,
    confirmed_screenshot_text: str | None = None,
    confirmed_audio_transcript: str | None = None,
    precomputed_missing: list[str] | None = None,
) -> str:
    """Build a structured JSON complaint draft for machine-readable download."""
    a = result.assessment
    generated_at = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    missing = (
        precomputed_missing
        if precomputed_missing is not None
        else _build_missing_info_list(result, inputs, screenshot_confirmed, audio_confirmed)
    )
    ss_content = (
        confirmed_screenshot_text
        if confirmed_screenshot_text is not None
        else a.extracted_screenshot_text
    )
    au_content = (
        confirmed_audio_transcript
        if confirmed_audio_transcript is not None
        else a.audio_transcript
    )

    payload: dict[str, Any] = {
        "draft_notice": (
            "This is a ScamSaathi AI complaint DRAFT only. "
            "It has NOT been submitted. Review, correct, and file at cybercrime.gov.in."
        ),
        "generated_at": generated_at,
        "incident_overview": {
            "suspected_fraud_category": a.suspected_category.value,
            "communication_channel": channel.value,
            "claimed_organization": a.claimed_organization or None,
            "detected_language": a.detected_language,
            "heuristic_warning_score": result.risk_score,
            "risk_level": result.risk_level,
            "score_notice": "Rule-based indicators only — NOT a verified fraud probability.",
        },
        "financial_details": {
            "incident_date_user_provided": inputs.incident_date or None,
            "incident_time_user_provided": inputs.incident_time or None,
            "financial_loss_inr_user_provided": inputs.financial_loss_inr or None,
            "bank_or_platform_user_provided": inputs.bank_name or None,
            "utr_or_transaction_id_user_provided": inputs.utr_reference or None,
            "data_notice": "No amounts, dates, or reference numbers were invented by ScamSaathi AI.",
        },
        "sender_information": {
            "sender_contact_user_provided": inputs.sender_contact or None,
            "suspicious_links_defanged": result.defanged_links,
        },
        "incident_description": {
            "ai_summary": a.summary_plain_language,
            "suspicious_requests_observed": a.suspicious_requests,
            "payment_demands_observed": a.payment_demands,
            "urgency_indicators_observed": a.urgency_indicators,
            "impersonation_indicators_observed": a.impersonation_indicators,
            "additional_details_user_provided": inputs.additional_details or None,
        },
        "user_exposure": {
            "actions_taken": {
                "clicked_link": exposure.clicked_link,
                "installed_app": exposure.installed_app,
                "shared_sensitive_info": exposure.shared_sensitive_info,
                "transferred_money": exposure.transferred_money,
                "experiencing_coercion": exposure.experiencing_coercion,
            },
            "additional_actions_user_provided": inputs.actions_already_taken or None,
        },
        "evidence": {
            "sources_analyzed": a.sources_analyzed,
            "screenshot_text": {
                "content": ss_content or None,
                "confirmed_by_user": screenshot_confirmed,
                "confirmation_notice": _CONFIRMATION_TAG[screenshot_confirmed],
            },
            "audio_transcript": {
                "content": au_content or None,
                "confirmed_by_user": audio_confirmed,
                "confirmation_notice": _CONFIRMATION_TAG[audio_confirmed],
            },
            "available_evidence_user_provided": inputs.available_evidence or None,
            "risk_indicators_triggered": [
                {
                    "label": ti.label,
                    "weight_points": ti.weight,
                    "source_basis": ti.source_basis,
                    "evidence_excerpt": ti.evidence_excerpt[:200],
                }
                for ti in result.triggered_indicators
            ],
        },
        "missing_or_uncertain_information": missing,
        "how_to_submit": {
            "online_portal": OFFICIAL_PORTAL_URL,
            "financial_fraud_helpline": OFFICIAL_HELPLINE,
            "note": "ScamSaathi AI never files complaints automatically. This is a draft only.",
        },
    }

    return json.dumps(payload, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# Family protection message builder  (deterministic multilingual templates)
# ---------------------------------------------------------------------------

# Template keys map to (ScamCategory, OutputLanguage) pairs.
# Fallback: English template for all missing combinations.

_FAMILY_INTRO: dict[str, str] = {
    "English": "⚠️ IMPORTANT SAFETY WARNING — Please Read Carefully",
    "Hindi": "⚠️ महत्वपूर्ण सुरक्षा चेतावनी — कृपया ध्यान से पढ़ें",
    "Marathi": "⚠️ महत्त्वाचा सुरक्षा इशारा — कृपया काळजीपूर्वक वाचा",
    "Hinglish": "⚠️ IMPORTANT SAFETY WARNING — Dhyan se padhein",
}

_FAMILY_FOOTER: dict[str, str] = {
    "English": (
        "\n📞 If you lost money or shared bank details, call 1930 (24x7) immediately.\n"
        "🌐 Official complaint portal: cybercrime.gov.in\n"
        "🏦 Also call your bank using the number on the back of your card."
    ),
    "Hindi": (
        "\n📞 अगर पैसे गए या बैंक जानकारी शेयर हुई, तो तुरंत 1930 (24x7) पर कॉल करें।\n"
        "🌐 शिकायत पोर्टल: cybercrime.gov.in\n"
        "🏦 अपने डेबिट/क्रेडिट कार्ड के पीछे लिखे नंबर से बैंक को भी कॉल करें।"
    ),
    "Marathi": (
        "\n📞 पैसे गेले किंवा बँकेची माहिती शेअर झाली असल्यास, लगेच 1930 (24x7) वर कॉल करा।\n"
        "🌐 तक्रार पोर्टल: cybercrime.gov.in\n"
        "🏦 तुमच्या कार्डाच्या मागे असलेल्या नंबरवरून बँकेला देखील कॉल करा।"
    ),
    "Hinglish": (
        "\n📞 Agar paise gaye ya bank details share hui, toh turant 1930 (24x7) par call karein.\n"
        "🌐 Complaint portal: cybercrime.gov.in\n"
        "🏦 Apne card ke peeche likhe official number se bank ko bhi call karein."
    ),
}

_VERIFY_INSTRUCTIONS: dict[str, str] = {
    "English": (
        "✅ WHAT TO DO:\n"
        "  - Do NOT reply, click any link, or scan any QR code.\n"
        "  - Verify any claim by calling your bank/organisation using the official number\n"
        "    on the back of your card or on the official website — not from the message.\n"
        "  - Talk to a trusted family member before taking any action."
    ),
    "Hindi": (
        "✅ क्या करें:\n"
        "  - जवाब न दें, कोई लिंक न खोलें, कोई QR कोड न स्कैन करें।\n"
        "  - बैंक या संस्था की जानकारी उनके आधिकारिक नंबर से verify करें —\n"
        "    मैसेज में दिए नंबर से नहीं।\n"
        "  - कोई भी कदम उठाने से पहले घर के किसी भरोसेमंद सदस्य से बात करें।"
    ),
    "Marathi": (
        "✅ काय करावे:\n"
        "  - उत्तर देऊ नका, कोणताही लिंक उघडू नका, QR कोड स्कॅन करू नका।\n"
        "  - बँक किंवा संस्थेची माहिती त्यांच्या अधिकृत नंबरवरून तपासा —\n"
        "    मेसेजमधील नंबरवरून नाही।\n"
        "  - कोणतीही कृती करण्यापूर्वी घरातील विश्वासू व्यक्तीशी बोला।"
    ),
    "Hinglish": (
        "✅ Kya karein:\n"
        "  - Reply mat karein, koi link mat kholein, QR code mat scan karein.\n"
        "  - Bank ya organisation ko unke official number se verify karein —\n"
        "    message mein diye number se nahi.\n"
        "  - Kuch bhi karne se pehle ghar ke kisi bharosemand member se baat karein."
    ),
}

# Per-category, per-language warning body templates.
# Keys: (category_value, language).  Missing → English fallback.
_CATEGORY_WARNINGS: dict[tuple[str, str], str] = {
    # --- Bank KYC Phishing ---
    (ScamCategory.BANK_KYC_PHISHING.value, "English"): (
        "🚨 SUSPECTED SCAM: Fake Bank KYC / Account Blocking Message\n\n"
        "Someone sent a message claiming your bank account will be blocked unless you\n"
        "click a link, download an app, or share your OTP or PIN.\n\n"
        "❌ WHAT NOT TO DO:\n"
        "  - NEVER share your OTP, UPI PIN, ATM PIN, CVV, or netbanking password\n"
        "    with anyone — even if they claim to be from your bank.\n"
        "  - NEVER click links or download apps from SMS or WhatsApp messages.\n"
        "  - Banks NEVER ask you to update KYC by clicking a link in an SMS."
    ),
    (ScamCategory.BANK_KYC_PHISHING.value, "Hindi"): (
        "🚨 संदिग्ध स्कैम: नकली बैंक KYC / खाता ब्लॉक मैसेज\n\n"
        "किसी ने मैसेज भेजा है कि आपका बैंक खाता बंद हो जाएगा —\n"
        "जब तक आप लिंक पर क्लिक न करें, OTP या PIN न दें।\n\n"
        "❌ क्या न करें:\n"
        "  - OTP, UPI PIN, ATM PIN, CVV किसी को भी न बताएं — चाहे वो बैंक का कहे।\n"
        "  - SMS या WhatsApp के किसी भी लिंक पर क्लिक न करें।\n"
        "  - बैंक कभी भी SMS लिंक से KYC अपडेट करने के लिए नहीं कहता।"
    ),
    (ScamCategory.BANK_KYC_PHISHING.value, "Marathi"): (
        "🚨 संशयास्पद फसवणूक: बनावट बँक KYC / खाते बंद संदेश\n\n"
        "कोणीतरी संदेश पाठवला आहे की तुमचे बँक खाते बंद होईल —\n"
        "जर तुम्ही लिंक उघडली नाही, OTP किंवा PIN दिला नाही तर.\n\n"
        "❌ काय करू नये:\n"
        "  - OTP, UPI PIN, ATM PIN, CVV कोणालाही सांगू नका — बँकेचे म्हणाले तरी.\n"
        "  - SMS किंवा WhatsApp मधील कोणत्याही लिंकवर क्लिक करू नका.\n"
        "  - बँक कधीही SMS मधील लिंकद्वारे KYC अपडेट करण्यास सांगत नाही."
    ),
    (ScamCategory.BANK_KYC_PHISHING.value, "Hinglish"): (
        "🚨 Suspected Scam: Naqli Bank KYC / Account Band Karne Ka Message\n\n"
        "Kisine message bheja hai ki aapka bank account band ho jayega —\n"
        "jab tak aap link click na karein, OTP ya PIN na dein.\n\n"
        "❌ Kya na karein:\n"
        "  - OTP, UPI PIN, ATM PIN, CVV kisi ko bhi na batayein — chahe bank ka kahe.\n"
        "  - SMS ya WhatsApp ke kisi bhi link par click mat karein.\n"
        "  - Bank kabhi bhi SMS link se KYC update karne ko nahi kehta."
    ),
    # --- Digital Arrest ---
    (ScamCategory.DIGITAL_ARREST.value, "English"): (
        "🚨 SUSPECTED SCAM: Fake 'Digital Arrest' Threat\n\n"
        "Someone is threatening arrest by police, CBI, or customs over a phone or\n"
        "video call, and demanding money to 'clear your name'.\n\n"
        "❌ WHAT NOT TO DO:\n"
        "  - Real police, CBI, courts, and RBI NEVER conduct 'digital arrests'\n"
        "    over WhatsApp or video calls.\n"
        "  - NEVER pay any 'security deposit', 'bail amount', or 'RBI clearance fee'.\n"
        "  - NEVER stay on a continuous call under their instructions — hang up."
    ),
    (ScamCategory.DIGITAL_ARREST.value, "Hindi"): (
        "🚨 संदिग्ध स्कैम: नकली 'डिजिटल अरेस्ट' धमकी\n\n"
        "कोई फोन या वीडियो कॉल पर पुलिस, CBI या कस्टम के नाम से\n"
        "गिरफ्तारी की धमकी दे रहा है और पैसे मांग रहा है।\n\n"
        "❌ क्या न करें:\n"
        "  - असली पुलिस, CBI, अदालत और RBI WhatsApp पर 'डिजिटल अरेस्ट' नहीं करते।\n"
        "  - कोई भी 'सिक्योरिटी डिपॉज़िट' या 'जमानत रकम' न दें।\n"
        "  - कॉल काट दें — उनके निर्देश पर लगातार कॉल पर न रहें।"
    ),
    (ScamCategory.DIGITAL_ARREST.value, "Marathi"): (
        "🚨 संशयास्पद फसवणूक: बनावट 'डिजिटल अटक' धमकी\n\n"
        "कोणी फोन किंवा व्हिडिओ कॉलवर पोलिस, CBI च्या नावाने\n"
        "अटकेची धमकी देत आहे आणि पैसे मागत आहे.\n\n"
        "❌ काय करू नये:\n"
        "  - खरी पोलिस, CBI, न्यायालय कधीही WhatsApp वर 'डिजिटल अटक' करत नाहीत.\n"
        "  - कोणतीही 'सिक्युरिटी डिपॉझिट' किंवा 'जामीन रक्कम' देऊ नका.\n"
        "  - फोन कट करा — त्यांच्या सांगण्यावर सतत कॉलवर राहू नका."
    ),
    (ScamCategory.DIGITAL_ARREST.value, "Hinglish"): (
        "🚨 Suspected Scam: Naqli 'Digital Arrest' Dhamki\n\n"
        "Koi phone ya video call par police, CBI ke naam se\n"
        "giraftari ki dhamki de raha hai aur paisa maang raha hai.\n\n"
        "❌ Kya na karein:\n"
        "  - Asli police, CBI, court aur RBI WhatsApp par 'digital arrest' nahi karte.\n"
        "  - Koi bhi 'security deposit' ya 'bail amount' mat dijiye.\n"
        "  - Call kaat dein — unke kehne par lagaataar call par mat rahein."
    ),
    # --- UPI Payment Fraud ---
    (ScamCategory.UPI_PAYMENT_FRAUD.value, "English"): (
        "🚨 SUSPECTED SCAM: Fake UPI / QR Code Payment Trick\n\n"
        "Someone is asking you to scan a QR code or enter your UPI PIN to\n"
        "'receive' money. This is a trick — it will send money OUT of your account.\n\n"
        "❌ WHAT NOT TO DO:\n"
        "  - To RECEIVE money, you NEVER need to enter your UPI PIN or scan a QR code.\n"
        "  - Entering your UPI PIN ALWAYS sends money — it never receives.\n"
        "  - Decline any unexpected UPI 'collect' request in your payment app."
    ),
    (ScamCategory.UPI_PAYMENT_FRAUD.value, "Hindi"): (
        "🚨 संदिग्ध स्कैम: नकली UPI / QR कोड पेमेंट ट्रिक\n\n"
        "कोई QR स्कैन करने या UPI PIN डालने को कह रहा है\n"
        "ताकि आपको 'पैसे मिलें' — यह धोखा है, पैसे आपके खाते से जाएंगे।\n\n"
        "❌ क्या न करें:\n"
        "  - पैसे RECEIVE करने के लिए कभी UPI PIN नहीं डालते और न QR स्कैन करते।\n"
        "  - UPI PIN डालने से पैसे हमेशा बाहर जाते हैं — कभी अंदर नहीं आते।\n"
        "  - कोई भी अनजान UPI 'collect' request तुरंत decline करें।"
    ),
    (ScamCategory.UPI_PAYMENT_FRAUD.value, "Marathi"): (
        "🚨 संशयास्पद फसवणूक: बनावट UPI / QR कोड पेमेंट युक्ती\n\n"
        "कोणीतरी QR स्कॅन करायला किंवा UPI PIN टाकायला सांगत आहे\n"
        "म्हणजे 'पैसे मिळतील' — हे खोटे आहे, पैसे खात्यातून जातील.\n\n"
        "❌ काय करू नये:\n"
        "  - पैसे RECEIVE करण्यासाठी कधीही UPI PIN टाकू नका किंवा QR स्कॅन करू नका.\n"
        "  - UPI PIN टाकल्यावर पैसे नेहमी बाहेर जातात — कधीही आत येत नाहीत.\n"
        "  - कोणतीही अनोळखी UPI 'collect' request लगेच नाकारा."
    ),
    (ScamCategory.UPI_PAYMENT_FRAUD.value, "Hinglish"): (
        "🚨 Suspected Scam: Naqli UPI / QR Code Payment Trick\n\n"
        "Koi QR scan karne ya UPI PIN daalne ko keh raha hai\n"
        "'paise receive karne ke liye' — yeh dhokha hai, paisa aapke account se jayega.\n\n"
        "❌ Kya na karein:\n"
        "  - Paise RECEIVE karne ke liye kabhi UPI PIN nahi daalna padta ya QR scan nahi karna.\n"
        "  - UPI PIN dalne se paisa hamesha bahar jata hai — andar kabhi nahi aata.\n"
        "  - Koi bhi anjaan UPI 'collect' request turant decline karein."
    ),
    # --- Government Impersonation ---
    (ScamCategory.GOVERNMENT_IMPERSONATION.value, "English"): (
        "🚨 SUSPECTED SCAM: Fake Government / Utility Department Message\n\n"
        "Someone is posing as a government official, electricity board, or tax department,\n"
        "threatening service disconnection and asking you to pay or install an app.\n\n"
        "❌ WHAT NOT TO DO:\n"
        "  - Do NOT install any .apk file or app sent over SMS or WhatsApp.\n"
        "  - Do NOT call numbers written inside the message.\n"
        "  - Verify electricity, tax, or Aadhaar notices directly at official .gov.in portals."
    ),
    (ScamCategory.GOVERNMENT_IMPERSONATION.value, "Hindi"): (
        "🚨 संदिग्ध स्कैम: नकली सरकारी / बिजली विभाग का मैसेज\n\n"
        "कोई सरकारी अधिकारी, बिजली विभाग या टैक्स विभाग बनकर\n"
        "सेवा बंद करने की धमकी दे रहा है और पैसे या ऐप इंस्टॉल करने को कह रहा है।\n\n"
        "❌ क्या न करें:\n"
        "  - SMS या WhatsApp से आई कोई भी .apk फाइल या ऐप इंस्टॉल न करें।\n"
        "  - मैसेज में लिखे नंबर पर कॉल न करें।\n"
        "  - बिजली बिल, टैक्स, Aadhaar की जानकारी .gov.in पोर्टल से ही verify करें।"
    ),
    (ScamCategory.GOVERNMENT_IMPERSONATION.value, "Marathi"): (
        "🚨 संशयास्पद फसवणूक: बनावट सरकारी / महावितरण संदेश\n\n"
        "कोणीतरी सरकारी अधिकारी, वीज मंडळ किंवा कर विभाग म्हणून\n"
        "सेवा बंद करण्याची धमकी देत आहे आणि पैसे किंवा अ‍ॅप इन्स्टॉल करायला सांगत आहे.\n\n"
        "❌ काय करू नये:\n"
        "  - SMS किंवा WhatsApp वरून आलेली कोणतीही .apk फाइल किंवा अ‍ॅप इन्स्टॉल करू नका.\n"
        "  - संदेशात लिहिलेल्या नंबरवर कॉल करू नका.\n"
        "  - वीज बिल, कर, Aadhaar माहिती .gov.in पोर्टलवरूनच तपासा."
    ),
    (ScamCategory.GOVERNMENT_IMPERSONATION.value, "Hinglish"): (
        "🚨 Suspected Scam: Naqli Sarkaari / Bijli Vibhag ka Message\n\n"
        "Koi sarkaari adhikari, bijli board ya tax vibhag bankar\n"
        "service band karne ki dhamki de raha hai aur paisa ya app install karne ko keh raha hai.\n\n"
        "❌ Kya na karein:\n"
        "  - SMS ya WhatsApp se aaya koi bhi .apk file ya app install mat karein.\n"
        "  - Message mein likhe number par call mat karein.\n"
        "  - Bijli bill, tax, Aadhaar ki jaankari .gov.in portal se hi verify karein."
    ),
    # --- Fake Job Offers ---
    (ScamCategory.FAKE_JOB_OFFERS.value, "English"): (
        "🚨 SUSPECTED SCAM: Fake Work-From-Home / Job Offer\n\n"
        "Someone offered an easy job or task with high daily earnings,\n"
        "and is now asking you to pay a 'registration' or 'task unlock' fee first.\n\n"
        "❌ WHAT NOT TO DO:\n"
        "  - Genuine employers NEVER ask you to pay money to get a job or earn wages.\n"
        "  - Do NOT transfer any 'deposit' or 'registration fee' via UPI or bank transfer.\n"
        "  - Be cautious of Telegram/WhatsApp groups promising guaranteed daily income."
    ),
    (ScamCategory.FAKE_JOB_OFFERS.value, "Hindi"): (
        "🚨 संदिग्ध स्कैम: नकली वर्क-फ्रॉम-होम / नौकरी ऑफर\n\n"
        "किसी ने आसान काम और ज़्यादा कमाई का वादा किया,\n"
        "और अब 'रजिस्ट्रेशन' या 'टास्क अनलॉक' के लिए पैसे मांग रहा है।\n\n"
        "❌ क्या न करें:\n"
        "  - असली नियोक्ता नौकरी देने के लिए कभी पैसे नहीं मांगते।\n"
        "  - UPI या बैंक से कोई भी 'डिपॉज़िट' या 'रजिस्ट्रेशन फीस' ट्रांसफर न करें।\n"
        "  - Telegram/WhatsApp ग्रुप जो गारंटीड इनकम का वादा करें, उनसे सावधान रहें।"
    ),
    (ScamCategory.FAKE_JOB_OFFERS.value, "Marathi"): (
        "🚨 संशयास्पद फसवणूक: बनावट वर्क-फ्रॉम-होम / नोकरी ऑफर\n\n"
        "कोणीतरी सोप्या कामाचे आणि जास्त कमाईचे आश्वासन दिले,\n"
        "आणि आता 'नोंदणी' किंवा 'टास्क अनलॉक' साठी पैसे मागत आहे.\n\n"
        "❌ काय करू नये:\n"
        "  - खरे नोकरीदाते नोकरी देण्यासाठी कधीही पैसे मागत नाहीत.\n"
        "  - UPI किंवा बँकेद्वारे कोणतीही 'डिपॉझिट' किंवा 'नोंदणी शुल्क' ट्रान्सफर करू नका.\n"
        "  - हमखास रोजची कमाई वचन देणाऱ्या Telegram/WhatsApp गटांपासून सावध राहा."
    ),
    (ScamCategory.FAKE_JOB_OFFERS.value, "Hinglish"): (
        "🚨 Suspected Scam: Naqli Work-From-Home / Naukri Offer\n\n"
        "Kisine aasaan kaam aur zyada kamai ka wada kiya,\n"
        "aur ab 'registration' ya 'task unlock' ke liye paisa maang raha hai.\n\n"
        "❌ Kya na karein:\n"
        "  - Asli employers kabhi naukri dene ke liye paisa nahi maangte.\n"
        "  - UPI ya bank se koi bhi 'deposit' ya 'registration fee' transfer mat karein.\n"
        "  - Guaranteed daily income wale Telegram/WhatsApp groups se savdhaan rahein."
    ),
    # --- Lottery / Reward Scams ---
    (ScamCategory.LOTTERY_REWARD_SCAMS.value, "English"): (
        "🚨 SUSPECTED SCAM: Fake Lottery / Prize / KBC Reward Message\n\n"
        "Someone claims you have won a large cash prize or lottery,\n"
        "but asks you to pay a 'processing fee' or 'GST' to claim it.\n\n"
        "❌ WHAT NOT TO DO:\n"
        "  - Real lotteries and prize schemes NEVER ask winners to pay fees upfront.\n"
        "  - Do NOT transfer any amount to 'claim' your prize.\n"
        "  - Ignore and delete the message — this is a well-known fraud pattern."
    ),
    (ScamCategory.LOTTERY_REWARD_SCAMS.value, "Hindi"): (
        "🚨 संदिग्ध स्कैम: नकली लॉटरी / इनाम / KBC मैसेज\n\n"
        "किसी ने कहा है कि आपने बड़ा इनाम जीता है,\n"
        "लेकिन 'प्रोसेसिंग फीस' या 'GST' पहले देने को कह रहा है।\n\n"
        "❌ क्या न करें:\n"
        "  - असली लॉटरी कभी जीतने वालों से पहले पैसे नहीं मांगती।\n"
        "  - इनाम 'क्लेम' करने के लिए कोई रकम ट्रांसफर न करें।\n"
        "  - मैसेज को ignore करें और delete कर दें — यह एक जानी-मानी ठगी है।"
    ),
    (ScamCategory.LOTTERY_REWARD_SCAMS.value, "Marathi"): (
        "🚨 संशयास्पद फसवणूक: बनावट लॉटरी / बक्षीस / KBC संदेश\n\n"
        "कोणीतरी म्हटले आहे की तुम्ही मोठे बक्षीस जिंकले आहे,\n"
        "पण 'प्रोसेसिंग फी' किंवा 'GST' आधी द्यायला सांगत आहे.\n\n"
        "❌ काय करू नये:\n"
        "  - खऱ्या लॉटऱ्या विजेत्यांकडून आधी पैसे कधीही मागत नाहीत.\n"
        "  - बक्षीस 'क्लेम' करण्यासाठी कोणतीही रक्कम ट्रान्सफर करू नका.\n"
        "  - संदेश ignore करा आणि delete करा — ही एक प्रसिद्ध फसवणूक आहे."
    ),
    (ScamCategory.LOTTERY_REWARD_SCAMS.value, "Hinglish"): (
        "🚨 Suspected Scam: Naqli Lottery / Inaam / KBC Message\n\n"
        "Kisine kaha hai ki aapne bada inaam jeeta hai,\n"
        "lekin 'processing fee' ya 'GST' pehle dene ko keh raha hai.\n\n"
        "❌ Kya na karein:\n"
        "  - Asli lottery kabhi winners se pehle paisa nahi maangte.\n"
        "  - Inaam 'claim' karne ke liye koi raqam transfer mat karein.\n"
        "  - Message ko ignore karein aur delete kar dein — yeh jaani-maani thagi hai."
    ),
    # --- Investment Scams ---
    (ScamCategory.INVESTMENT_SCAMS.value, "English"): (
        "🚨 SUSPECTED SCAM: Fake Investment / Guaranteed Returns Scheme\n\n"
        "Someone is offering very high or 'guaranteed' daily returns on investment,\n"
        "often through WhatsApp or Telegram groups.\n\n"
        "❌ WHAT NOT TO DO:\n"
        "  - No legitimate investment guarantees high fixed daily returns.\n"
        "  - Do NOT transfer money to unknown UPI IDs or bank accounts.\n"
        "  - Report investment fraud to SEBI at sebi.gov.in or call 1800-266-7575."
    ),
    (ScamCategory.INVESTMENT_SCAMS.value, "Hindi"): (
        "🚨 संदिग्ध स्कैम: नकली निवेश / गारंटीड रिटर्न योजना\n\n"
        "कोई बहुत ज़्यादा या 'गारंटीड' रोज़ाना रिटर्न का वादा कर रहा है,\n"
        "अक्सर WhatsApp या Telegram ग्रुप के ज़रिए।\n\n"
        "❌ क्या न करें:\n"
        "  - कोई भी वैध निवेश गारंटीड ऊँचे रोज़ाना रिटर्न की गारंटी नहीं देता।\n"
        "  - अनजान UPI ID या बैंक खाते में पैसे ट्रांसफर न करें।\n"
        "  - निवेश धोखाधड़ी की शिकायत SEBI को sebi.gov.in पर करें।"
    ),
    (ScamCategory.INVESTMENT_SCAMS.value, "Marathi"): (
        "🚨 संशयास्पद फसवणूक: बनावट गुंतवणूक / हमी परताव्याची योजना\n\n"
        "कोणीतरी खूप जास्त किंवा 'हमखास' रोजचा परतावा देण्याचे वचन देत आहे,\n"
        "बहुतेक WhatsApp किंवा Telegram गटांद्वारे.\n\n"
        "❌ काय करू नये:\n"
        "  - कोणतीही कायदेशीर गुंतवणूक हमखास जास्त रोजचा परतावा देण्याची हमी देत नाही.\n"
        "  - अनोळखी UPI ID किंवा बँक खात्यात पैसे ट्रान्सफर करू नका.\n"
        "  - गुंतवणूक फसवणुकीची तक्रार SEBI ला sebi.gov.in वर करा."
    ),
    (ScamCategory.INVESTMENT_SCAMS.value, "Hinglish"): (
        "🚨 Suspected Scam: Naqli Investment / Guaranteed Returns Scheme\n\n"
        "Koi bahut zyada ya 'guaranteed' roz ka return ka wada kar raha hai,\n"
        "aksar WhatsApp ya Telegram groups ke zariye.\n\n"
        "❌ Kya na karein:\n"
        "  - Koi bhi legit investment guaranteed high daily returns ki guarantee nahi deta.\n"
        "  - Anjaan UPI ID ya bank account mein paisa transfer mat karein.\n"
        "  - Investment fraud ki shikayat SEBI ko sebi.gov.in par karein."
    ),
}

# Default / insufficient evidence template
_DEFAULT_WARNING: dict[str, str] = {
    "English": (
        "⚠️ CAUTION: Suspicious Communication Received\n\n"
        "A message or communication with some suspicious characteristics was received.\n"
        "The specific fraud pattern could not be fully confirmed from the submitted content.\n\n"
        "❌ WHAT NOT TO DO:\n"
        "  - Do NOT click links, scan QR codes, or reply to the sender.\n"
        "  - Do NOT share personal, banking, or identification details.\n"
        "  - Verify any claim independently through official channels."
    ),
    "Hindi": (
        "⚠️ सावधान: संदिग्ध संदेश प्राप्त हुआ\n\n"
        "एक संदिग्ध संदेश या कॉल आया है।\n"
        "जमा की गई जानकारी से पूरी तरह पुष्टि नहीं हो सकी।\n\n"
        "❌ क्या न करें:\n"
        "  - कोई लिंक क्लिक न करें, QR स्कैन न करें, या जवाब न दें।\n"
        "  - बैंक, Aadhaar या कोई भी व्यक्तिगत जानकारी न दें।\n"
        "  - किसी भी दावे को आधिकारिक माध्यम से स्वतंत्र रूप से verify करें।"
    ),
    "Marathi": (
        "⚠️ सावधान: संशयास्पद संदेश प्राप्त झाला\n\n"
        "एक संशयास्पद संदेश किंवा कॉल आला आहे.\n"
        "सादर केलेल्या माहितीवरून पूर्णपणे पुष्टी होऊ शकली नाही.\n\n"
        "❌ काय करू नये:\n"
        "  - कोणताही लिंक क्लिक करू नका, QR स्कॅन करू नका किंवा उत्तर देऊ नका.\n"
        "  - बँक, Aadhaar किंवा कोणतीही वैयक्तिक माहिती देऊ नका.\n"
        "  - कोणत्याही दाव्याची अधिकृत माध्यमातून स्वतंत्रपणे पडताळणी करा."
    ),
    "Hinglish": (
        "⚠️ Savdhan: Sandehjanak Sandesh Mila\n\n"
        "Ek sandehjanak message ya call aaya hai.\n"
        "Jama ki gayi jaankari se poori tarah se confirm nahi ho saka.\n\n"
        "❌ Kya na karein:\n"
        "  - Koi link click mat karein, QR scan mat karein, ya jawab mat dein.\n"
        "  - Bank, Aadhaar ya koi bhi personal jaankari mat dein.\n"
        "  - Kisi bhi daave ko official madhyam se independently verify karein."
    ),
}


def generate_family_warning(
    result: RiskAssessmentResult,
    language: OutputLanguage = OutputLanguage.ENGLISH,
    claimed_organization: str | None = None,
) -> str:
    """
    Build a plain-text family protection warning using deterministic multilingual templates.

    No Gemini API call is made. No personal information or invented data is included.
    Does not contain clickable links.
    """
    lang = language.value
    category = result.assessment.suspected_category.value

    intro = _FAMILY_INTRO.get(lang, _FAMILY_INTRO["English"])
    body = _CATEGORY_WARNINGS.get(
        (category, lang),
        _CATEGORY_WARNINGS.get(
            (category, "English"),
            _DEFAULT_WARNING.get(lang, _DEFAULT_WARNING["English"]),
        ),
    )
    verify = _VERIFY_INSTRUCTIONS.get(lang, _VERIFY_INSTRUCTIONS["English"])
    footer = _FAMILY_FOOTER.get(lang, _FAMILY_FOOTER["English"])

    org_note = ""
    if claimed_organization:
        if lang == "Hindi":
            org_note = f"\n  ध्यान दें: यह संदेश '{claimed_organization}' के नाम से आया है।\n  इस नाम का उपयोग धोखेबाज अक्सर करते हैं — हमेशा आधिकारिक माध्यम से verify करें।"
        elif lang == "Marathi":
            org_note = f"\n  लक्षात ठेवा: हा संदेश '{claimed_organization}' च्या नावाने आला आहे.\n  हे नाव फसवणूक करणारे अनेकदा वापरतात — नेहमी अधिकृत माध्यमातून तपासा."
        elif lang == "Hinglish":
            org_note = f"\n  Dhyan dein: Yeh message '{claimed_organization}' ke naam se aaya hai.\n  Yeh naam dhokhebaaz aksar use karte hain — hamesha official madhyam se verify karein."
        else:
            org_note = f"\n  Note: This message claims to be from '{claimed_organization}'.\n  Fraudsters frequently misuse this name — always verify through official channels."

    sections = [intro, "", body]
    if org_note:
        sections.append(org_note)
    sections += ["", verify, footer]

    return "\n".join(sections)
