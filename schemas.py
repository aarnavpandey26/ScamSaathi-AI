"""Pydantic data models for ScamSaathi AI structured analysis and protection workflows."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ScamCategory(StrEnum):
    """Supported scam categories for classification."""

    BANK_KYC_PHISHING = "Bank KYC phishing"
    DIGITAL_ARREST = "Digital arrest"
    UPI_PAYMENT_FRAUD = "UPI payment fraud"
    FAKE_JOB_OFFERS = "Fake job offers"
    LOTTERY_REWARD_SCAMS = "Lottery and reward scams"
    INVESTMENT_SCAMS = "Investment scams"
    GOVERNMENT_IMPERSONATION = "Government impersonation"
    OTHER_OR_INSUFFICIENT = "Other or insufficient evidence"


class MessageChannel(StrEnum):
    """Communication channel where the suspicious message was received."""

    SMS = "SMS"
    WHATSAPP = "WhatsApp"
    EMAIL = "Email"
    PHONE_CALL = "Phone / Voice Call"
    OTHER = "Other / Unknown"


class OutputLanguage(StrEnum):
    """Preferred language for user-facing explanations."""

    ENGLISH = "English"
    HINDI = "Hindi"
    MARATHI = "Marathi"
    HINGLISH = "Hinglish"


EvidenceSource = Literal["text", "screenshot", "audio", "cross_source"]


class MediaAttachment(BaseModel):
    """In-memory media payload validated before sending to Gemini (never written to disk)."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    kind: Literal["image", "audio"]
    filename: str
    mime_type: str
    data: bytes
    size_bytes: int
    duration_seconds: float | None = None
    source_label: str = ""


class SuspiciousIndicator(BaseModel):
    """Single risk indicator paired with a simple explanation, source, and evidence."""

    title: str = Field(
        ...,
        description="Short plain-language name for the suspicious indicator.",
    )
    category: str = Field(
        ...,
        description=(
            "Indicator type such as OTP/PIN/Password Request, Arrest/Legal Threat, "
            "Immediate Payment Demand, Remote-Access App Request, Suspicious URL, "
            "Artificial Urgency, Unsolicited Reward, Impersonation, or Contradiction."
        ),
    )
    severity: Literal["high", "medium", "low"] = Field(
        ...,
        description="Relative concern level of this single indicator.",
    )
    source: EvidenceSource = Field(
        default="text",
        description=(
            "Where this indicator came from: 'text', 'screenshot', 'audio', or 'cross_source'."
        ),
    )
    simple_explanation: str = Field(
        ...,
        description=(
            "Clear, respectful, jargon-free explanation of why this is a warning sign "
            "for a senior citizen or first-time digital user, in the requested output language."
        ),
    )
    evidence_quote: str = Field(
        ...,
        description=(
            "Exact short excerpt from the text, visible screenshot text, or audio transcript "
            "supporting this indicator."
        ),
    )


class SourceEvidenceItem(BaseModel):
    """Evidence snippet explicitly linked to its input modality."""

    source: EvidenceSource = Field(
        ...,
        description="Modality where this evidence was observed: text, screenshot, audio, or cross_source.",
    )
    detail: str = Field(
        ...,
        description="Exact observed phrase, visual detail, or spoken quote.",
    )


class GeminiScamAssessment(BaseModel):
    """Structured JSON schema produced by Gemini for text and multimodal scam triage."""

    detected_language: str = Field(
        ...,
        description="Primary language(s) observed in the submitted message, screenshot, or audio.",
    )
    preferred_output_language: str = Field(
        default="English",
        description="Language used for explanations in this assessment.",
    )
    sources_analyzed: list[Literal["text", "screenshot", "audio"]] = Field(
        default_factory=list,
        description="Input modalities analyzed in this assessment.",
    )
    suspected_category: ScamCategory = Field(
        ...,
        description="Most likely suspected scam category based strictly on observed indicators.",
    )
    secondary_categories: list[ScamCategory] = Field(
        default_factory=list,
        description="Any additional overlapping scam categories observed.",
    )
    claimed_organization: str | None = Field(
        default=None,
        description=(
            "Organization, bank, police agency, or government body the sender claims "
            "to represent, or null if none is stated."
        ),
    )
    summary_plain_language: str = Field(
        ...,
        description=(
            "2-3 simple sentences in the requested output language summarizing what the "
            "inputs show and why warning signs exist, without claiming proof of fraud or safety."
        ),
    )
    extracted_screenshot_text: str | None = Field(
        default=None,
        description=(
            "Visible text extracted from uploaded screenshot(s), or null if no screenshot was provided. "
            "Must remain unconfirmed until reviewed by the user."
        ),
    )
    screenshot_visual_observations: list[str] = Field(
        default_factory=list,
        description=(
            "Visual observations from screenshot(s) such as payment QR codes, fake logos, "
            "WhatsApp/SMS UI cues, or collect prompts (never execute QR codes or URLs)."
        ),
    )
    audio_transcript: str | None = Field(
        default=None,
        description=(
            "Transcript of uploaded or recorded audio in its original spoken language/script "
            "(or Romanized Hinglish as appropriate), or null if no audio was provided. "
            "Must remain unconfirmed until reviewed by the user."
        ),
    )
    unclear_speech_flags: list[str] = Field(
        default_factory=list,
        description=(
            "Notes about muffled audio, background noise, cut-off words, or ambiguous speech "
            "that could not be transcribed with confidence."
        ),
    )
    contradictory_information: list[str] = Field(
        default_factory=list,
        description=(
            "Any contradictions within or across text, screenshot, and audio (for example, "
            "different claimed organizations, conflicting payment amounts, mismatched phone numbers/domains)."
        ),
    )
    suspicious_requests: list[str] = Field(
        default_factory=list,
        description="Actions the sender/caller asks the recipient to perform.",
    )
    payment_demands: list[str] = Field(
        default_factory=list,
        description="Any money, UPI transfer, QR scan, fine, deposit, or fee demanded.",
    )
    urgency_indicators: list[str] = Field(
        default_factory=list,
        description="Threats, deadlines, or pressure tactics forcing quick action.",
    )
    impersonation_indicators: list[str] = Field(
        default_factory=list,
        description="Signals suggesting claimed authority or brand impersonation.",
    )
    suspicious_links: list[str] = Field(
        default_factory=list,
        description="URLs, shortened links, domains, or app-download prompts observed.",
    )
    supporting_evidence: list[str] = Field(
        default_factory=list,
        description="Exact snippets or phrases used as evidence of risk.",
    )
    source_tagged_evidence: list[SourceEvidenceItem] = Field(
        default_factory=list,
        description="Supporting evidence items explicitly tagged with text, screenshot, audio, or cross_source.",
    )
    indicators: list[SuspiciousIndicator] = Field(
        default_factory=list,
        description="Detailed suspicious indicators with source tags, simple explanations, and quotes.",
    )
    missing_context_or_uncertainties: list[str] = Field(
        default_factory=list,
        description=(
            "Details that cannot be verified from the submitted inputs alone (showing why "
            "indicators are not definitive proof)."
        ),
    )
    model_risk_signal: Literal["high", "moderate", "uncertain_low"] = Field(
        ...,
        description=(
            "Overall model triage signal. Never classify any suspicious communication as 'safe'."
        ),
    )

    @field_validator(
        "sources_analyzed",
        "secondary_categories",
        "screenshot_visual_observations",
        "unclear_speech_flags",
        "contradictory_information",
        "suspicious_requests",
        "payment_demands",
        "urgency_indicators",
        "impersonation_indicators",
        "suspicious_links",
        "supporting_evidence",
        "source_tagged_evidence",
        "indicators",
        "missing_context_or_uncertainties",
        mode="before",
    )
    @classmethod
    def _coerce_none_to_list(cls, value: object) -> object:
        return [] if value is None else value


class UserExposureState(BaseModel):
    """Self-reported exposure actions taken by the user (no credentials collected)."""

    clicked_link: bool = False
    installed_app: bool = False
    shared_sensitive_info: bool = False
    transferred_money: bool = False
    experiencing_coercion: bool = False


class TriggeredRuleScore(BaseModel):
    """Transparent breakdown of one deterministic weighted indicator."""

    indicator_key: str
    label: str
    weight: int
    source_basis: Literal["deterministic_text", "validated_gemini_evidence", "both"]
    evidence_excerpt: str


class URLInspectionResult(BaseModel):
    """Offline structural inspection of a single extracted URL (never fetched or executed)."""

    defanged_url: str
    hostname: str | None = None
    is_ip_address: bool = False
    is_shortener: bool = False
    has_embedded_credentials: bool = False
    has_unusual_encoding_or_unicode: bool = False
    has_misleading_structure: bool = False
    is_malformed: bool = False
    structural_flags: list[str] = Field(default_factory=list)
    inspection_notice: str = (
        "Structural URL inspection only — this is NOT a live reputation, DNS, or maliciousness check."
    )


RiskLevelLabel = Literal[
    "High risk",
    "Elevated risk",
    "Limited indicators",
]


class RiskAssessmentResult(BaseModel):
    """Combined deterministic weighted + validated Gemini evidence risk assessment."""

    risk_level: RiskLevelLabel
    risk_score: int = Field(..., ge=0, le=100)
    insufficient_evidence: bool = False
    insufficient_evidence_reason: str | None = None
    triggered_indicators: list[TriggeredRuleScore] = Field(default_factory=list)
    validated_gemini_indicators: list[SuspiciousIndicator] = Field(default_factory=list)
    rejected_unverified_indicators: list[SuspiciousIndicator] = Field(default_factory=list)
    negation_context_notes: list[str] = Field(default_factory=list)
    url_inspections: list[URLInspectionResult] = Field(default_factory=list)
    deterministic_flags: list[str] = Field(default_factory=list)
    distinction_notice: str
    defanged_links: list[str] = Field(default_factory=list)
    assessment: GeminiScamAssessment


class TrustedSourceRef(BaseModel):
    """Official hardcoded trusted source loaded from trusted_sources.json (immutable)."""

    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    kind: Literal["portal", "helpline", "advisory"]
    value: str
    description: str


class ProtectionAction(BaseModel):
    """Actionable protective step for the user, linked to trusted official sources."""

    priority: Literal["IMMEDIATE", "URGENT", "PRECAUTIONARY"]
    title: str
    steps: list[str]
    trusted_sources: list[TrustedSourceRef] = Field(default_factory=list)


class ProtectionPlan(BaseModel):
    """Complete protective action workflow tailored to risk and user exposure."""

    emergency_level: Literal[
        "EMERGENCY_FINANCIAL_OR_REMOTE_ACCESS",
        "HIGH_ALERT_EXPOSURE",
        "PREVENTIVE_TRIAGE",
    ]
    headline: str
    helpline_number: str = "1930"
    portal_url: str = "https://cybercrime.gov.in/"
    trusted_sources: list[TrustedSourceRef] = Field(default_factory=list)
    actions: list[ProtectionAction]
    do_not_do: list[str]
    incident_notes_template: str
