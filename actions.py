"""Rule-based trusted action engine, official resource loader, and synthetic demo scenarios."""

from __future__ import annotations

import io
import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Literal

from schemas import (
    MediaAttachment,
    MessageChannel,
    ProtectionAction,
    ProtectionPlan,
    RiskAssessmentResult,
    ScamCategory,
    TrustedSourceRef,
    UserExposureState,
)

OFFICIAL_HELPLINE = "1930"
OFFICIAL_PORTAL_URL = "https://cybercrime.gov.in/"
RBI_KYC_ADVISORY_URL = "https://www.rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=57244"
RBI_CONSUMER_ADVISORY_URL = "https://www.rbi.org.in/scripts/FS_PressRelease.aspx?prid=53185"

_FALLBACK_TRUSTED_SOURCES: dict[str, TrustedSourceRef] = {
    "cybercrime_portal": TrustedSourceRef(
        id="cybercrime_portal",
        name="National Cyber Crime Reporting Portal",
        kind="portal",
        value=OFFICIAL_PORTAL_URL,
        description="Official Government of India portal to report cyber frauds and suspicious communications.",
    ),
    "helpline_1930": TrustedSourceRef(
        id="helpline_1930",
        name="Financial Cyber Fraud Helpline",
        kind="helpline",
        value=OFFICIAL_HELPLINE,
        description="Official 24x7 national helpline for reporting financial cyber fraud in India.",
    ),
    "rbi_kyc_advisory": TrustedSourceRef(
        id="rbi_kyc_advisory",
        name="RBI KYC Fraud Advisory",
        kind="advisory",
        value=RBI_KYC_ADVISORY_URL,
        description="Reserve Bank of India press release warning citizens against KYC update frauds.",
    ),
    "rbi_consumer_awareness": TrustedSourceRef(
        id="rbi_consumer_awareness",
        name="RBI Consumer Awareness Advisory",
        kind="advisory",
        value=RBI_CONSUMER_ADVISORY_URL,
        description="Reserve Bank of India consumer awareness advisory on digital financial safety.",
    ),
}


@lru_cache(maxsize=1)
def _load_trusted_sources_cached() -> tuple[tuple[str, TrustedSourceRef], ...]:
    """Load hardcoded official sources from trusted_sources.json once as an immutable tuple."""
    sources_path = Path(__file__).resolve().parent / "trusted_sources.json"
    loaded: dict[str, TrustedSourceRef] = dict(_FALLBACK_TRUSTED_SOURCES)
    if sources_path.exists():
        try:
            payload = json.loads(sources_path.read_text(encoding="utf-8"))
            for item in payload.get("sources", []):
                ref = TrustedSourceRef.model_validate(item)
                # Enforce exact trusted values so external overrides cannot alter official targets.
                if (
                    ref.id in _FALLBACK_TRUSTED_SOURCES
                    and ref.value == _FALLBACK_TRUSTED_SOURCES[ref.id].value
                ):
                    loaded[ref.id] = ref
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            loaded = dict(_FALLBACK_TRUSTED_SOURCES)
    return tuple(loaded.items())


def load_trusted_sources() -> dict[str, TrustedSourceRef]:
    """Return a fresh dict mapping to immutable TrustedSourceRef instances."""
    return dict(_load_trusted_sources_cached())


@dataclass(frozen=True)
class DemoScenario:
    """Synthetic demo scenario for safe testing and hackathon walkthroughs."""

    title: str
    language_label: str
    channel: MessageChannel
    category_hint: str
    message: str


SYNTHETIC_DEMO_SCENARIOS: list[DemoScenario] = [
    DemoScenario(
        title="1. Bank KYC Phishing (Hinglish SMS)",
        language_label="Hinglish",
        channel=MessageChannel.SMS,
        category_hint="Bank KYC phishing",
        message=(
            "Dear Customer, aapka SBI bank account aaj raat 11:59 PM par BLOCK kar diya "
            "jayega kyunki aapka PAN aur KYC update pending hai. Turant apna KYC verify "
            "karein is link par: http://sbi-kyc-update-alert.example/verify ya call karein "
            "98XXXXXX12 par. Ignore karne par ₹5,000 penalty lagegi."
        ),
    ),
    DemoScenario(
        title="2. Digital Arrest Scam (English / Hindi WhatsApp)",
        language_label="English + Hindi",
        channel=MessageChannel.WHATSAPP,
        category_hint="Digital arrest",
        message=(
            "URGENT NOTICE FROM MUMBAI CYBER POLICE & CBI: A parcel booked on your Aadhaar "
            "containing illegal items has been seized. You are placed under DIGITAL ARREST. "
            "Stay on WhatsApp video call for verification and kisi ko bhi ghar par mat batana. "
            "To avoid immediate arrest warrant, transfer ₹45,000 refundable RBI security "
            "deposit via UPI within 30 minutes."
        ),
    ),
    DemoScenario(
        title="3. UPI Payment / QR Fraud (Hindi / Hinglish)",
        language_label="Hinglish",
        channel=MessageChannel.WHATSAPP,
        category_hint="UPI payment fraud",
        message=(
            "Namaste uncle ji, main aapka purana sofa kharidne ke liye ₹12,000 advance bhej "
            "raha hoon. Maine aapko ek QR code aur UPI collect request bheja hai. Paise "
            "receive karne ke liye bas QR scan karke apna UPI PIN enter kar dijiye, 2 minute "
            "mein credit ho jayega."
        ),
    ),
    DemoScenario(
        title="4. Government / Utility Impersonation (Marathi SMS)",
        language_label="Marathi",
        channel=MessageChannel.SMS,
        category_hint="Government impersonation",
        message=(
            "सूचना: तुमचे महावितरण (MSEDCL) वीज बिल अपडेट न झाल्यामुळे आज रात्री ९ वाजता "
            "वीज कनेक्शन बंद केले जाईल. तात्काळ वीज बिल आणि PM-KISAN सब्सिडी पडताळणीसाठी "
            "MSEDCL_Support.apk डाउनलोड करा किंवा http://mahavitaran-help.example/pay वर जा."
        ),
    ),
    DemoScenario(
        title="5. Fake Work-From-Home Job Offer (English WhatsApp)",
        language_label="English",
        channel=MessageChannel.WHATSAPP,
        category_hint="Fake job offers",
        message=(
            "Congratulations! Your number is shortlisted for Amazon/Flipkart product rating "
            "part-time work from home. Earn ₹3,500 to ₹7,000 daily in 1 hour. To unlock "
            "task batch #4 and withdraw your bonus, deposit ₹1,500 refundable registration "
            "fee to our HR UPI ID now. Limited slots today!"
        ),
    ),
    DemoScenario(
        title="6. Lottery & Reward Scam (Hinglish)",
        language_label="Hinglish",
        channel=MessageChannel.WHATSAPP,
        category_hint="Lottery and reward scams",
        message=(
            "BADHAI HO! KBC Lucky Draw 2026 mein aapka mobile number ₹25,00,000 jeeta hai! "
            "Aapki lottery claim karne ke liye turant ₹4,999 GST & processing fee bhejein. "
            "Yeh offer sirf aaj shaam 5 baje tak valid hai."
        ),
    ),
    DemoScenario(
        title="7. Unclear / Insufficient Evidence (English Email)",
        language_label="English",
        channel=MessageChannel.EMAIL,
        category_hint="Other or insufficient evidence",
        message=(
            "Hello, your service appointment #4821 has been rescheduled to tomorrow morning. "
            "Please check your official customer portal if you need to change the slot."
        ),
    ),
]


def _build_category_guidance(
    category: ScamCategory,
    sources: dict[str, TrustedSourceRef],
) -> ProtectionAction:
    """Return tailored protective advice linked to official RBI / Government sources."""
    if category == ScamCategory.DIGITAL_ARREST:
        return ProtectionAction(
            priority="URGENT",
            title="Digital Arrest Warning — Hang Up & Verify Independently",
            steps=[
                "Indian Police, CBI, ED, TRAI, Customs, and Courts NEVER conduct 'digital arrests' over WhatsApp, Skype, or video calls.",
                "Legitimate authorities NEVER demand money, 'security deposits', or bail transfers to clear your name.",
                "Disconnect the call immediately and speak openly with a trusted family member — scammers rely on secrecy and fear.",
            ],
            trusted_sources=[sources["helpline_1930"], sources["cybercrime_portal"]],
        )
    if category == ScamCategory.BANK_KYC_PHISHING:
        return ProtectionAction(
            priority="URGENT",
            title="Protect Your Bank Account & KYC via Official Bank Channels",
            steps=[
                "Banks do NOT ask you to update KYC by clicking SMS links or downloading APK files.",
                "To verify KYC status, visit your bank branch in person or use your bank's official app from Google Play Store / Apple App Store.",
                "Use only the official customer care number printed on the back of your debit/credit card or bank passbook.",
            ],
            trusted_sources=[sources["rbi_kyc_advisory"], sources["rbi_consumer_awareness"]],
        )
    if category == ScamCategory.UPI_PAYMENT_FRAUD:
        return ProtectionAction(
            priority="URGENT",
            title="UPI & QR Safety Rule — Receiving Money Never Needs a PIN",
            steps=[
                "To RECEIVE money on UPI, you NEVER enter your UPI PIN, scan a QR code, or approve a collect request.",
                "Entering your UPI PIN or scanning a QR code ALWAYS sends money OUT of your account.",
                "Decline any unexpected UPI collect requests inside your official payment app.",
            ],
            trusted_sources=[sources["rbi_consumer_awareness"], sources["helpline_1930"]],
        )
    if category == ScamCategory.GOVERNMENT_IMPERSONATION:
        return ProtectionAction(
            priority="URGENT",
            title="Verify Government & Utility Notices Independently",
            steps=[
                "Do not call phone numbers written inside the suspicious message or install any .apk files.",
                "Check electricity bills, Aadhaar, pension, or subsidy status only through official .gov.in portals or your local office.",
            ],
            trusted_sources=[sources["cybercrime_portal"], sources["rbi_consumer_awareness"]],
        )
    if category in (
        ScamCategory.FAKE_JOB_OFFERS,
        ScamCategory.LOTTERY_REWARD_SCAMS,
        ScamCategory.INVESTMENT_SCAMS,
    ):
        return ProtectionAction(
            priority="PRECAUTIONARY",
            title="Never Pay Upfront Fees for Prizes, Jobs, or Guaranteed Returns",
            steps=[
                "Genuine employers never charge 'registration' or 'task unlock' fees, and real lotteries do not demand upfront processing charges.",
                "Be cautious of guaranteed daily profits or pressure to deposit money quickly via WhatsApp or Telegram.",
            ],
            trusted_sources=[sources["rbi_consumer_awareness"], sources["cybercrime_portal"]],
        )
    return ProtectionAction(
        priority="PRECAUTIONARY",
        title="Verify Independently Using Official Channels",
        steps=[
            "Even when observed indicators are limited or unclear, never assume a suspicious communication is safe.",
            "Verify directly using an independently obtained official website, official bank branch, or printed card-back helpline.",
        ],
        trusted_sources=[sources["rbi_consumer_awareness"], sources["cybercrime_portal"]],
    )


def _build_incident_notes(
    assessment_result: RiskAssessmentResult | None,
    exposure: UserExposureState,
) -> str:
    """Create a credential-free summary the user can read out to 1930 or cybercrime.gov.in."""
    exposed_flags: list[str] = []
    if exposure.transferred_money:
        exposed_flags.append("Money transferred")
    if exposure.shared_sensitive_info:
        exposed_flags.append("Sensitive info entered/shared")
    if exposure.installed_app:
        exposed_flags.append("Suspicious/remote-access app installed")
    if exposure.clicked_link:
        exposed_flags.append("Link clicked")
    if exposure.experiencing_coercion:
        exposed_flags.append("Experiencing coercion or threats")
    exposure_summary = ", ".join(exposed_flags) if exposed_flags else "Received suspicious message only (no action taken)"

    if assessment_result is None:
        return (
            "--- Incident Notes for Bank / 1930 / cybercrime.gov.in (Do NOT add OTP/PIN/Password) ---\n"
            f"User Situation: {exposure_summary}\n"
            "Keep ready before calling your bank or 1930:\n"
            "1. Date, time, and amount of any transaction (if money was sent)\n"
            "2. Bank name, UPI transaction ID / UTR number\n"
            "3. Sender phone number, email, or UPI ID from the suspicious message\n"
            "4. Screenshots of the message and transaction receipt"
        )

    a = assessment_result.assessment
    links_text = (
        ", ".join(assessment_result.defanged_links)
        if assessment_result.defanged_links
        else "None extracted"
    )
    sources_text = ", ".join(a.sources_analyzed) if a.sources_analyzed else "text"
    return (
        "--- Incident Notes for Bank / 1930 / cybercrime.gov.in (Do NOT add OTP/PIN/Password) ---\n"
        f"Sources Reviewed: {sources_text}\n"
        f"Suspected Scam Type: {a.suspected_category.value}\n"
        f"Heuristic Warning Score: {assessment_result.risk_level} "
        f"({assessment_result.risk_score}/100 — indicators only, not proof)\n"
        f"Claimed Organization: {a.claimed_organization or 'Not specified'}\n"
        f"Observed Links (defanged): {links_text}\n"
        f"User Situation: {exposure_summary}\n"
        "Details to keep ready when calling your bank or 1930:\n"
        "- Exact transaction date/time, amount, and UTR/UPI reference ID (if paid)\n"
        "- Sender phone number / WhatsApp number / UPI ID\n"
        "- Screenshots of the chat/SMS (never share your OTP, PIN, CVV, or password)"
    )


EmergencyLevel = Literal[
    "EMERGENCY_FINANCIAL_OR_REMOTE_ACCESS",
    "HIGH_ALERT_EXPOSURE",
    "PREVENTIVE_TRIAGE",
]


def _resolve_emergency_header(
    exposure: UserExposureState,
) -> tuple[EmergencyLevel, str]:
    """Determine emergency level and headline from user exposure state."""
    if exposure.transferred_money:
        return (
            "EMERGENCY_FINANCIAL_OR_REMOTE_ACCESS",
            "MONEY TRANSFERRED — ACT IMMEDIATELY (Golden Hour): Contact your bank using its "
            "official card-back/passbook number, call 1930, and report on cybercrime.gov.in.",
        )
    if exposure.shared_sensitive_info or exposure.installed_app:
        return (
            "EMERGENCY_FINANCIAL_OR_REMOTE_ACCESS",
            "ACT IMMEDIATELY: Secure your bank credentials/device now, call your bank via its "
            "official number, and keep 1930 ready.",
        )
    if exposure.experiencing_coercion:
        return (
            "HIGH_ALERT_EXPOSURE",
            "COERCION / THREAT ALERT: Disconnect immediately — real police, CBI, RBI, and courts "
            "never threaten arrest or demand money over calls or chats.",
        )
    if exposure.clicked_link:
        return (
            "HIGH_ALERT_EXPOSURE",
            "LINK CLICKED — HIGH ALERT: Close the webpage immediately, do not enter details, and "
            "monitor your bank accounts.",
        )
    return (
        "PREVENTIVE_TRIAGE",
        "RECEIVED MESSAGE ONLY — GOOD PAUSE: You have not acted yet. Do not reply, click, or pay; "
        "verify through official channels and report if suspicious.",
    )


def _build_exposure_actions(
    exposure: UserExposureState,
    sources: dict[str, TrustedSourceRef],
) -> list[ProtectionAction]:
    """Build prioritized actions specific to the user's reported exposure state."""
    actions: list[ProtectionAction] = []

    if exposure.transferred_money:
        # Strict priority order: 1) Official bank contact, 2) 1930 helpline, 3) cybercrime.gov.in
        actions.extend(
            [
                ProtectionAction(
                    priority="IMMEDIATE",
                    title="1. Contact Your Bank Immediately Using Independently Obtained Official Info",
                    steps=[
                        "Call the official customer care number printed on the back of your debit/credit card, your official bank passbook, or visit your nearest branch.",
                        "NEVER call any phone number written inside the suspicious message, screenshot, or email.",
                        "Ask the bank to freeze disputed transactions, block your UPI ID / cards if needed, and log a fraud dispute with the UTR / transaction ID.",
                    ],
                    trusted_sources=[sources["rbi_consumer_awareness"], sources["rbi_kyc_advisory"]],
                ),
                ProtectionAction(
                    priority="IMMEDIATE",
                    title="2. Call Financial Cyber Fraud Helpline 1930",
                    steps=[
                        "Dial 1930 immediately (available 24x7 across India) to initiate rapid inter-bank fund-hold requests.",
                        "Keep your transaction amount, date/time, bank name, and UTR/UPI reference number ready.",
                    ],
                    trusted_sources=[sources["helpline_1930"]],
                ),
                ProtectionAction(
                    priority="IMMEDIATE",
                    title="3. File a Complaint on Official Portal cybercrime.gov.in",
                    steps=[
                        f"Visit {OFFICIAL_PORTAL_URL} and submit your financial cyber fraud report with transaction details and screenshots.",
                        "Save your acknowledgement number for follow-up with your bank and local police.",
                    ],
                    trusted_sources=[sources["cybercrime_portal"]],
                ),
            ]
        )

    if exposure.shared_sensitive_info:
        actions.append(
            ProtectionAction(
                priority="IMMEDIATE",
                title="Entered Sensitive Info — Freeze Credentials & Alert Your Bank",
                steps=[
                    "Immediately call your bank using the official number on the back of your debit/credit card or passbook (never a number from the message).",
                    "Ask the bank to block or reset your compromised card, netbanking password, UPI PIN, or account access.",
                    "Change reused passwords immediately from a clean, trusted device and monitor SMS alerts for unauthorized debits.",
                    f"If any unauthorized debit occurs, call {OFFICIAL_HELPLINE} and report at {OFFICIAL_PORTAL_URL}.",
                ],
                trusted_sources=[
                    sources["rbi_kyc_advisory"],
                    sources["helpline_1930"],
                    sources["cybercrime_portal"],
                ],
            )
        )

    if exposure.installed_app:
        actions.append(
            ProtectionAction(
                priority="IMMEDIATE",
                title="Installed Suspicious App — Disconnect Internet & Remove App Now",
                steps=[
                    "Turn ON Airplane Mode (or switch OFF Mobile Data and Wi-Fi) immediately so remote viewers lose screen access.",
                    "Check your phone for AnyDesk, TeamViewer, QuickSupport, RustDesk, or unknown .apk apps installed outside official app stores, and uninstall them.",
                    "Do NOT open banking, UPI, or email apps on this phone until a trusted technician or family member confirms it is clean.",
                    f"From another clean phone, call your bank's official number and {OFFICIAL_HELPLINE} if any suspicious alerts appear.",
                ],
                trusted_sources=[sources["rbi_consumer_awareness"], sources["helpline_1930"]],
            )
        )

    if exposure.experiencing_coercion:
        actions.append(
            ProtectionAction(
                priority="IMMEDIATE" if not exposure.transferred_money else "URGENT",
                title="Experiencing Coercion or Threats — Break Isolation & Hang Up",
                steps=[
                    "Hang up the voice or video call and stop replying on WhatsApp/SMS right away.",
                    "Real law enforcement (Police, CBI, ED, Courts) NEVER conducts 'digital arrest', never keeps you on continuous video calls, and never demands secrecy or deposits.",
                    "Tell a trusted family member, neighbour, or local police station immediately — scammers depend on fear and isolation.",
                    f"Report extortion, impersonation, or threats on {OFFICIAL_PORTAL_URL} or call {OFFICIAL_HELPLINE}.",
                ],
                trusted_sources=[sources["cybercrime_portal"], sources["helpline_1930"]],
            )
        )

    if exposure.clicked_link:
        actions.append(
            ProtectionAction(
                priority="URGENT",
                title="Clicked a Link — Close Tab, Delete Downloads & Watch Alerts",
                steps=[
                    "Close the browser tab immediately without entering any details or tapping 'Allow' / 'Download'.",
                    "Check your Downloads folder and delete any unfamiliar file (especially .apk files) without opening it.",
                    "Verify your bank balance using your official banking app or official bank number.",
                ],
                trusted_sources=[sources["rbi_kyc_advisory"], sources["rbi_consumer_awareness"]],
            )
        )

    if not actions:
        actions.append(
            ProtectionAction(
                priority="PRECAUTIONARY",
                title="Only Received the Message — Safe Verification & Blocking Steps",
                steps=[
                    "Do NOT click links, scan QR codes, call sender numbers, or reply.",
                    "If the message claims to be from your bank or government, verify independently via your bank passbook/card-back number or official .gov.in site.",
                    "Block and report the sender inside WhatsApp, SMS, or Email.",
                ],
                trusted_sources=[
                    sources["rbi_kyc_advisory"],
                    sources["rbi_consumer_awareness"],
                    sources["cybercrime_portal"],
                ],
            )
        )

    return actions


def build_protection_plan(
    exposure: UserExposureState,
    assessment_result: RiskAssessmentResult | None = None,
) -> ProtectionPlan:
    """Build a deterministic, rule-based protective action workflow linked to official sources."""
    sources = load_trusted_sources()
    emergency_level, headline = _resolve_emergency_header(exposure)
    actions = _build_exposure_actions(exposure, sources)

    if assessment_result is not None:
        actions.append(
            _build_category_guidance(assessment_result.assessment.suspected_category, sources)
        )

    if not exposure.transferred_money:
        actions.append(
            ProtectionAction(
                priority="PRECAUTIONARY",
                title="Official Indian Cyber Fraud Reporting & Guidance",
                steps=[
                    f"Financial Cyber Fraud Helpline: Call {OFFICIAL_HELPLINE} (24x7) if money or credentials may be at risk.",
                    f"Report suspicious messages, calls, or cyber incidents online at {OFFICIAL_PORTAL_URL}.",
                ],
                trusted_sources=[sources["helpline_1930"], sources["cybercrime_portal"]],
            )
        )

    do_not_do = [
        "Do NOT share OTP, UPI PIN, ATM PIN, CVV, or banking passwords with anyone — not even police, bank staff, or support agents.",
        "Do NOT call phone numbers provided inside the suspicious message, screenshot, or AI output.",
        "Do NOT install screen-sharing apps (AnyDesk, TeamViewer, etc.) or .apk files sent over WhatsApp/SMS.",
        "Do NOT pay any 'processing fee', 'verification transfer', or 'security deposit' to receive money or clear a case.",
        "Do NOT stay silent out of fear or embarrassment — talk to a trusted family member right away.",
    ]

    return ProtectionPlan(
        emergency_level=emergency_level,
        headline=headline,
        helpline_number=OFFICIAL_HELPLINE,
        portal_url=OFFICIAL_PORTAL_URL,
        trusted_sources=list(sources.values()),
        actions=actions,
        do_not_do=do_not_do,
        incident_notes_template=_build_incident_notes(assessment_result, exposure),
    )


@lru_cache(maxsize=1)
def _build_synthetic_demo_png_bytes() -> bytes:
    """Render the synthetic demo PNG bytes once and cache in memory (lazy-imports PIL)."""
    from PIL import Image, ImageDraw, ImageFont

    width, height = 760, 480
    img = Image.new("RGB", (width, height), color=(236, 229, 221))
    draw = ImageDraw.Draw(img)

    draw.rectangle([(0, 0), (width, 72)], fill=(7, 94, 84))
    try:
        font = ImageFont.load_default(size=17)
        small_font = ImageFont.load_default(size=14)
    except TypeError:
        font = ImageFont.load_default()
        small_font = font
    draw.text((24, 14), "SYNTHETIC DEMO - +91 98XXXXXX12 (Unknown Sender)", fill=(255, 255, 255), font=font)
    draw.text((24, 42), "Claimed Display Name: SBI KYC Helpdesk Alert", fill=(210, 240, 230), font=small_font)

    draw.rounded_rectangle([(24, 94), (728, 412)], radius=14, fill=(255, 255, 255), outline=(210, 210, 210))
    lines = [
        "URGENT NOTICE - SBI BANK KYC SUSPENDED",
        "",
        "Dear Customer, aapka SBI bank account aaj raat 11:59 PM",
        "par BLOCK kar diya jayega kyunki PAN aur e-KYC pending hai.",
        "",
        "Turant verify karne ke liye link kholein:",
        "http://sbi-kyc-update-alert.example/verify",
        "",
        "Ya Rs. 2,500 verification charge UPI ID:",
        "sbi.kyc.verify@exampleupi par bhejein.",
        "Ignore karne par account freeze + Rs. 5,000 fine hoga.",
    ]
    y = 112
    for line in lines:
        draw.text((42, y), line, fill=(30, 30, 30), font=font)
        y += 26

    draw.text((24, 434), "SYNTHETIC DEMO SCREENSHOT FOR SCAMSAATHI AI TESTING ONLY", fill=(110, 110, 110), font=small_font)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def generate_synthetic_demo_screenshot() -> MediaAttachment:
    """Create a synthetic in-memory WhatsApp KYC scam screenshot PNG (never saved to disk)."""
    data = _build_synthetic_demo_png_bytes()
    return MediaAttachment(
        kind="image",
        filename="synthetic_kyc_whatsapp_demo.png",
        mime_type="image/png",
        data=data,
        size_bytes=len(data),
        source_label="screenshot",
    )
