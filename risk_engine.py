"""Deterministic weighted risk engine, evidence validator, and negation handler."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Literal

from schemas import (
    GeminiScamAssessment,
    RiskAssessmentResult,
    RiskLevelLabel,
    ScamCategory,
    SuspiciousIndicator,
    TriggeredRuleScore,
    URLInspectionResult,
)
from url_inspector import (  # Re-exported for backward compatibility
    defang_url,
    extract_local_urls,
    inspect_url,
    inspect_urls_in_text,
    is_official_domain,
)

__all__ = [
    "DEFAULT_INDICATOR_WEIGHTS",
    "INDICATOR_LABELS",
    "assess_risk",
    "defang_url",
    "detect_deterministic_flags",
    "extract_local_urls",
    "inspect_url",
    "inspect_urls_in_text",
    "is_protective_negated_clause",
    "redact_sensitive_patterns",
    "validate_evidence_quote",
]

# Transparent, configurable indicator weights (each indicator counted at most once; capped at 100).
DEFAULT_INDICATOR_WEIGHTS: dict[str, int] = {
    "otp_pin_password_request": 35,
    "arrest_or_legal_threat": 30,
    "immediate_payment_demand": 25,
    "remote_access_app_request": 25,
    "suspicious_url_characteristics": 20,
    "artificial_urgency": 15,
    "unsolicited_reward": 15,
}

INDICATOR_LABELS: dict[str, str] = {
    "otp_pin_password_request": "Requests for OTP, PIN or password",
    "arrest_or_legal_threat": "Threats of arrest or legal consequences",
    "immediate_payment_demand": "Immediate payment demands",
    "remote_access_app_request": "Requests to install remote-access applications",
    "suspicious_url_characteristics": "Suspicious URL characteristics",
    "artificial_urgency": "Artificial urgency",
    "unsolicited_reward": "Unsolicited rewards",
}

_CLAUSE_SPLIT_RE = re.compile(r"[.!?\n;]+")
_WS_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"[a-z0-9\u0900-\u097f]+")

_OTP_PIN_PASS_REQUEST_RE = re.compile(
    r"\b(?:share|enter|send|provide|confirm|verify|type|give|tell|update|bhejein|batayein|daalein|dalen)\b"
    r"[^.!?\n]{0,45}\b(?:otp|upi\s*pin|atm\s*pin|mpin|tpin|pin|cvv|password|netbanking\s*(?:id|password))\b"
    r"|\b(?:otp|upi\s*pin|atm\s*pin|mpin|cvv|password)\b[^.!?\n]{0,30}\b(?:required|needed|enter|share|send|verify|daalein|batayein|bhejein)\b",
    re.IGNORECASE,
)
_ARREST_LEGAL_THREAT_RE = re.compile(
    r"\b(?:digital\s*arrest|arrest\s*warrant|non[- ]?bailable\s*warrant|cbi|ncb|ed\b|"
    r"cyber\s*police|mumbai\s*police|delhi\s*police|narcotics|money\s*laundering|"
    r"seized\s*parcel|aadhaar\s*misuse|legal\s*action|court\s*summons|jail|"
    r"giraftari|giraftar|police\s*case|kanooni\s*karwai)\b",
    re.IGNORECASE,
)
_IMMEDIATE_PAYMENT_DEMAND_RE = re.compile(
    r"\b(?:pay|transfer|send|deposit|remit|scan\s*qr|approve\s*(?:collect|upi)|bhejein|jama\s*karein|bhugtan)\b"
    r"[^.!?\n]{0,55}(?:₹|rs\.?|inr|\bupi(?!\s*pin)\b|\bfee\b|\bcharge\b|\bfine\b|\bpenalty\b|\bdeposit\b|\bamount\b|\d+)"
    r"|(?:₹|rs\.?|inr)\s*[\d,]+\s*(?:fee|fine|penalty|deposit|charge|transfer|immediately|turant|abhi|now)"
    r"|\b(?:processing\s*fee|registration\s*fee|security\s*deposit|verification\s*charge|bail\s*amount)\b",
    re.IGNORECASE,
)
_REMOTE_APP_REQUEST_RE = re.compile(
    r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|ammyy|ultraviewer|airdroid|"
    r"screen\s*shar(?:e|ing)|remote\s*access|remote\s*support)\b"
    r"|\b(?:install|download)\b[^.!?\n]{0,35}\b(?:[\w.-]+\.apk|apk\s*file|support\s*app)\b",
    re.IGNORECASE,
)
_ARTIFICIAL_URGENCY_RE = re.compile(
    r"\b(?:urgent|immediately|within\s*\d+\s*(?:hour|hr|minute|min)|today\s*only|"
    r"tonight|aaj\s*raat|last\s*warning|final\s*notice|will\s*be\s*(?:blocked|suspended|frozen|disconnected)|"
    r"band\s*kar\s*diya\s*jayega|बंद\s*केले\s*जाईल|तात्काळ|turant|abhi\s*ke\s*abhi|aaj\s*hi|tatkal)\b",
    re.IGNORECASE,
)
_UNSOLICITED_REWARD_RE = re.compile(
    r"\b(?:lottery|jackpot|kbc\s*lucky|lucky\s*draw|bumper\s*prize|prize\s*money|"
    r"you\s*(?:have\s*)?won|jeeta\s*hai|badhai\s*ho|congratulations[^.!?\n]{0,40}(?:won|shortlisted|reward|bonus)|"
    r"guaranteed\s*return|double\s*money|cash\s*reward|inaam)\b",
    re.IGNORECASE,
)

_PATTERN_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("otp_pin_password_request", _OTP_PIN_PASS_REQUEST_RE, "Requests sensitive credentials (OTP, PIN, CVV, or password)."),
    ("arrest_or_legal_threat", _ARREST_LEGAL_THREAT_RE, "Contains police, agency, warrant, or 'digital arrest' intimidation terms."),
    ("immediate_payment_demand", _IMMEDIATE_PAYMENT_DEMAND_RE, "Contains immediate payment, fee, fine, UPI, or QR transfer demand."),
    ("remote_access_app_request", _REMOTE_APP_REQUEST_RE, "Requests installing remote-access / screen-sharing apps or .apk files."),
    ("artificial_urgency", _ARTIFICIAL_URGENCY_RE, "Uses artificial urgency or threat of immediate blocking/disconnection."),
    ("unsolicited_reward", _UNSOLICITED_REWARD_RE, "Mentions unsolicited lottery, prize, jackpot, or guaranteed reward."),
)

_PROTECTIVE_NEGATION_RE = re.compile(
    r"\b(?:"
    r"never\s+(?:share|give|send|enter|disclose|tell|reveal|click|install|pay|transfer)\b|"
    r"do\s+not\s+(?:share|give|send|enter|disclose|click|install|download|pay|transfer|scan)\b|"
    r"don['’]?t\s+(?:share|give|send|enter|disclose|click|install|download|pay|transfer|scan)\b|"
    r"avoid\s+(?:sharing|clicking|installing|paying|scanning)\b|"
    r"(?:banks?|rbi|police|officials?|we|authorities)\s+(?:will\s+)?never\s+(?:ask|call|demand|conduct|arrest|send\s*links)\b|"
    r"beware\s+of\b|"
    r"stay\s+(?:alert|safe)\s+(?:against|from)\b|"
    r"(?:share|batayein|bhejein|den)\s+(?:mat|na)\s+karein\b|"
    r"kabhi\s+(?:bhi\s+)?(?:otp|pin|password|cvv)[^.!?\n]{0,25}(?:mat|na|nahi)\b|"
    r"शेअर\s*करू\s*नका|देऊ\s*नका|पाठवू\s*नका"
    r")",
    re.IGNORECASE,
)

_PII_REDACTION_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\b(otp|pin|cvv|password|mpin|upi\s*pin)\s*(?:is|:|=|-)?\s*\d{4,8}\b", re.IGNORECASE), r"\1 [REDACTED_CODE]", "OTP/PIN/CVV-like numbers"),
    (re.compile(r"\b(?:\d[\s-]?){13,19}\b"), "[REDACTED_ACCOUNT_OR_CARD]", "13-19 digit card/account numbers"),
    (re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b"), "[REDACTED_12_DIGIT_ID]", "12-digit Aadhaar-like numbers"),
    (re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.IGNORECASE), "[REDACTED_PAN]", "PAN-like identifiers"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]", "email addresses"),
)

_INDICATOR_KEY_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("otp_pin_password_request", ("otp", "pin", "password", "cvv", "mpin", "credential")),
    ("arrest_or_legal_threat", ("digital arrest", "arrest", "warrant", "police", "cbi", "legal", "jail", "court")),
    ("remote_access_app_request", ("remote", "anydesk", "teamviewer", "quicksupport", "rustdesk", "screen shar", ".apk", "install app")),
    ("immediate_payment_demand", ("payment", "upi", "qr", "transfer", "deposit", "fee", "fine", "penalty", "pay")),
    ("suspicious_url_characteristics", ("url", "link", "http", "hxxp", "domain", "website", "shortener")),
    ("artificial_urgency", ("urgen", "immediate", "deadline", "suspend", "block", "freeze", "threat", "fear", "last warning")),
    ("unsolicited_reward", ("reward", "lottery", "prize", "jackpot", "winner", "bonus", "kbc", "won")),
)


class _PreparedCorpus:
    """Normalized corpus wrapper that lazily builds its token set at most once."""

    __slots__ = ("_tokens", "norm")

    def __init__(self, text: str) -> None:
        self.norm = _WS_RE.sub(" ", (text or "").strip().lower())
        self._tokens: set[str] | None = None

    def matches_quote(self, quote: str) -> bool:
        """Verify whether quote matches via fast substring check or lazy token overlap."""
        norm_quote = _WS_RE.sub(" ", (quote or "").strip().lower()).strip("\"'`.,:;!?")
        if len(norm_quote) < 4 or not self.norm:
            return False
        if norm_quote in self.norm:
            return True
        quote_tokens = [tok for tok in _TOKEN_RE.findall(norm_quote) if len(tok) >= 3]
        if len(quote_tokens) < 2:
            return False
        if self._tokens is None:
            self._tokens = set(_TOKEN_RE.findall(self.norm))
        matched = sum(1 for tok in quote_tokens if tok in self._tokens)
        return (matched / len(quote_tokens)) >= 0.8 and matched >= 2


def redact_sensitive_patterns(text: str) -> tuple[str, list[str]]:
    """Mask obvious personal/financial identifiers locally before sending text to Gemini."""
    redacted = text
    applied: list[str] = []
    for pattern, replacement, label in _PII_REDACTION_RULES:
        if pattern.search(redacted):
            redacted = pattern.sub(replacement, redacted)
            applied.append(label)
    return redacted, applied


def is_protective_negated_clause(clause: str) -> bool:
    """Return True when a clause is a protective warning (e.g., 'never share your OTP')."""
    return bool(_PROTECTIVE_NEGATION_RE.search(clause or ""))


def validate_evidence_quote(quote: str, corpus: str) -> bool:
    """Verify whether a Gemini-quoted excerpt actually appears in the user-provided corpus."""
    return _PreparedCorpus(corpus).matches_quote(quote)


def _map_indicator_to_key(indicator: SuspiciousIndicator) -> str | None:
    """Map a Gemini indicator to one of the 7 canonical weighted risk categories."""
    blob = f"{indicator.category} {indicator.title} {indicator.evidence_quote}".lower()
    for key, keywords in _INDICATOR_KEY_KEYWORDS:
        if any(kw in blob for kw in keywords):
            return key
    return None


def _scan_active_patterns(active_text: str) -> tuple[dict[str, str], list[str]]:
    """Scan active non-negated text once across all 6 deterministic indicator regexes."""
    matches: dict[str, str] = {}
    flags: list[str] = []
    if not active_text:
        return matches, flags
    for key, pattern, description in _PATTERN_RULES:
        m = pattern.search(active_text)
        if m:
            matches[key] = m.group(0).strip()
            flags.append(description)
    return matches, flags


def _build_url_flags(url_inspections: list[URLInspectionResult]) -> list[str]:
    """Format deduplicated structural URL flags from already-inspected URL results."""
    if not url_inspections:
        return []
    flags = [f"Contains {len(url_inspections)} web link(s) — inspected structurally offline only."]
    seen: set[str] = set(flags)
    for ui in url_inspections:
        for sflag in ui.structural_flags:
            entry = f"[{ui.defanged_url}] {sflag}"
            if entry not in seen:
                seen.add(entry)
                flags.append(entry)
    return flags


def detect_deterministic_flags(
    text: str,
    *,
    precomputed_urls: list[URLInspectionResult] | None = None,
) -> list[str]:
    """Identify objective non-negated local text patterns without making external requests."""
    if not text:
        return []
    active_text = "\n".join(
        c.strip()
        for c in _CLAUSE_SPLIT_RE.split(text)
        if c.strip() and not is_protective_negated_clause(c)
    )
    url_inspections = (
        precomputed_urls if precomputed_urls is not None else inspect_urls_in_text(active_text)
    )
    _, pattern_flags = _scan_active_patterns(active_text)
    return [*_build_url_flags(url_inspections), *pattern_flags]


def _resolve_corpora(
    raw_message: str,
    assessment: GeminiScamAssessment,
    confirmed_screenshot_text: str | None,
    confirmed_audio_transcript: str | None,
    screenshot_confirmed: bool,
    audio_confirmed: bool,
) -> tuple[str, str, list[str]]:
    """Build confirmed corpus and partition protective negated clauses from active clauses."""
    ss_text = (
        (
            confirmed_screenshot_text
            if confirmed_screenshot_text is not None
            else (assessment.extracted_screenshot_text or "")
        )
        if screenshot_confirmed
        else ""
    )
    au_text = (
        (
            confirmed_audio_transcript
            if confirmed_audio_transcript is not None
            else (assessment.audio_transcript or "")
        )
        if audio_confirmed
        else ""
    )
    combined_corpus = "\n".join(p for p in (raw_message or "", ss_text, au_text) if p.strip())

    negation_notes: list[str] = []
    active_clauses: list[str] = []
    for raw_clause in _CLAUSE_SPLIT_RE.split(combined_corpus):
        clause = raw_clause.strip()
        if not clause:
            continue
        if is_protective_negated_clause(clause):
            suffix = "..." if len(clause) > 80 else ""
            negation_notes.append(f"Ignored protective/negated advisory clause: '{clause[:80]}{suffix}'")
        else:
            active_clauses.append(clause)
    return combined_corpus, "\n".join(active_clauses), negation_notes


def _validate_indicators(
    assessment: GeminiScamAssessment,
    prepared_full: _PreparedCorpus,
    prepared_active: _PreparedCorpus,
    screenshot_confirmed: bool,
) -> tuple[list[SuspiciousIndicator], list[SuspiciousIndicator], dict[str, str]]:
    """Validate Gemini indicators against confirmed non-negated corpora."""
    prepared_obs = (
        [_PreparedCorpus(obs) for obs in assessment.screenshot_visual_observations]
        if screenshot_confirmed
        else []
    )
    validated: list[SuspiciousIndicator] = []
    rejected: list[SuspiciousIndicator] = []
    gemini_matches: dict[str, str] = {}

    for ind in assessment.indicators:
        is_valid_text = prepared_full.matches_quote(ind.evidence_quote) and prepared_active.matches_quote(
            ind.evidence_quote
        )
        is_valid_vis = ind.source == "screenshot" and any(
            obs.matches_quote(ind.evidence_quote) for obs in prepared_obs
        )
        if is_valid_text or is_valid_vis:
            validated.append(ind)
            mapped_key = _map_indicator_to_key(ind)
            if mapped_key and mapped_key not in gemini_matches:
                gemini_matches[mapped_key] = ind.evidence_quote
        else:
            rejected.append(ind)
    return validated, rejected, gemini_matches


def _score_and_classify(
    active_weights: Mapping[str, int],
    det_matches: Mapping[str, str],
    gemini_matches: Mapping[str, str],
) -> tuple[int, RiskLevelLabel, list[TriggeredRuleScore]]:
    """Sum deduplicated indicator weights (capped at 100) and assign risk category."""
    triggered: list[TriggeredRuleScore] = []
    total = 0
    for key, weight in active_weights.items():
        in_det, in_gem = key in det_matches, key in gemini_matches
        if not (in_det or in_gem):
            continue
        basis: Literal["deterministic_text", "validated_gemini_evidence", "both"] = (
            "both"
            if (in_det and in_gem)
            else ("deterministic_text" if in_det else "validated_gemini_evidence")
        )
        excerpt = det_matches[key] if in_det else gemini_matches[key]
        total += max(0, int(weight))
        triggered.append(
            TriggeredRuleScore(
                indicator_key=key,
                label=INDICATOR_LABELS.get(key, key),
                weight=int(weight),
                source_basis=basis,
                evidence_excerpt=excerpt,
            )
        )
    capped = max(0, min(total, 100))
    level: RiskLevelLabel = (
        "High risk" if capped >= 70 else ("Elevated risk" if capped >= 40 else "Limited indicators")
    )
    return capped, level, triggered


def _collect_insufficient_reasons(
    capped_score: int,
    triggered_items: list[TriggeredRuleScore],
    validated_gemini: list[SuspiciousIndicator],
    assessment: GeminiScamAssessment,
    raw_message: str,
    screenshot_confirmed: bool,
    audio_confirmed: bool,
) -> list[str]:
    """Identify why an assessment below 40 points should be flagged as insufficient evidence."""
    if capped_score >= 40:
        return []
    reasons: list[str] = []
    if not triggered_items and not validated_gemini:
        reasons.append("No verified risk indicators matched in the submitted input.")
    if assessment.suspected_category == ScamCategory.OTHER_OR_INSUFFICIENT:
        reasons.append("Message lacks specific verifiable fraud indicators.")
    if not raw_message.strip():
        if not screenshot_confirmed and "screenshot" in assessment.sources_analyzed:
            reasons.append("Screenshot reading has not yet been confirmed by the user.")
        if not audio_confirmed and "audio" in assessment.sources_analyzed:
            reasons.append("Audio transcript has not yet been confirmed by the user.")
    if assessment.unclear_speech_flags:
        reasons.append("Audio contained unclear or muffled speech.")
    return reasons


def assess_risk(
    raw_message: str,
    assessment: GeminiScamAssessment,
    *,
    confirmed_screenshot_text: str | None = None,
    confirmed_audio_transcript: str | None = None,
    screenshot_confirmed: bool = True,
    audio_confirmed: bool = True,
    weights: Mapping[str, int] | None = None,
) -> RiskAssessmentResult:
    """Compute a transparent, capped heuristic score using deterministic rules + validated Gemini evidence."""
    active_weights = (
        {**DEFAULT_INDICATOR_WEIGHTS, **dict(weights)} if weights else DEFAULT_INDICATOR_WEIGHTS
    )
    combined_corpus, non_negated_corpus, negation_notes = _resolve_corpora(
        raw_message,
        assessment,
        confirmed_screenshot_text,
        confirmed_audio_transcript,
        screenshot_confirmed,
        audio_confirmed,
    )
    prepared_full = _PreparedCorpus(combined_corpus)
    prepared_active = _PreparedCorpus(non_negated_corpus)

    det_matches, pattern_flags = _scan_active_patterns(non_negated_corpus)
    verified_links = [
        lnk.strip()
        for lnk in (assessment.suspicious_links or ())
        if lnk and prepared_full.matches_quote(lnk)
    ]
    url_inspections = inspect_urls_in_text(combined_corpus, extra_urls=verified_links)
    flagged_urls = [
        ui for ui in url_inspections if ui.structural_flags or not is_official_domain(ui.hostname or "")
    ]
    if flagged_urls:
        u0 = flagged_urls[0]
        det_matches["suspicious_url_characteristics"] = (
            f"{u0.defanged_url} ({'; '.join(u0.structural_flags) or 'Non-official link'})"
        )

    validated_gemini, rejected_gemini, gemini_matches = _validate_indicators(
        assessment, prepared_full, prepared_active, screenshot_confirmed
    )
    capped_score, risk_level, triggered_items = _score_and_classify(
        active_weights, det_matches, gemini_matches
    )
    insufficient_reasons = _collect_insufficient_reasons(
        capped_score,
        triggered_items,
        validated_gemini,
        assessment,
        raw_message,
        screenshot_confirmed,
        audio_confirmed,
    )

    active_defanged = {defang_url(u) for u in extract_local_urls(non_negated_corpus)}
    active_urls = [ui for ui in url_inspections if ui.defanged_url in active_defanged]
    flags = [*_build_url_flags(active_urls), *pattern_flags]
    if assessment.contradictory_information:
        flags.append(
            f"Detected {len(assessment.contradictory_information)} contradiction(s) across submitted details."
        )
    if assessment.unclear_speech_flags:
        flags.append("Audio contained unclear or muffled speech — review and confirm the transcript.")
    if rejected_gemini:
        flags.append(
            f"Excluded {len(rejected_gemini)} AI indicator(s) whose quoted evidence was unverified or negated."
        )

    return RiskAssessmentResult(
        risk_level=risk_level,
        risk_score=capped_score,
        insufficient_evidence=bool(insufficient_reasons),
        insufficient_evidence_reason=" ".join(insufficient_reasons) if insufficient_reasons else None,
        triggered_indicators=triggered_items,
        validated_gemini_indicators=validated_gemini,
        rejected_unverified_indicators=rejected_gemini,
        negation_context_notes=negation_notes,
        url_inspections=url_inspections,
        deterministic_flags=flags,
        distinction_notice=(
            "Important Notice — Heuristic Warning-Sign Score, Not Proof: "
            "This score reflects transparent, rule-based warning signs verified against your input; "
            "it is NOT a verified probability of fraud or legal proof. A 'Limited indicators' or "
            "'Insufficient evidence' result NEVER means a communication is safe — always verify independently."
        ),
        defanged_links=[ui.defanged_url for ui in url_inspections],
        assessment=assessment,
    )
