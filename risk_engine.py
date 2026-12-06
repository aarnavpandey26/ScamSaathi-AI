"""Deterministic weighted risk engine, evidence validator, negation handler, and offline URL inspector."""

from __future__ import annotations

import ipaddress
import re
from typing import Mapping
from urllib.parse import urlsplit

from schemas import (
    GeminiScamAssessment,
    RiskAssessmentResult,
    RiskLevelLabel,
    ScamCategory,
    SuspiciousIndicator,
    TriggeredRuleScore,
    URLInspectionResult,
)

# Transparent, configurable indicator weights (each indicator counted at most once; total capped at 100).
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

# Regex patterns strictly for local inspection (never fetch, connect, or resolve URLs).
_URL_PATTERN = re.compile(
    r"(?:https?://|hxxps?://|www\.)[^\s<>\"'\)\]]+",
    re.IGNORECASE,
)

_SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "rb.gy",
    "is.gd",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
    "goo.gl",
    "ow.ly",
    "bit.do",
    "t.ly",
    "v.gd",
    "s.id",
}

_OFFICIAL_BRAND_DOMAINS = {
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "pnbindia.in",
    "rbi.org.in",
    "cybercrime.gov.in",
    "uidai.gov.in",
    "incometax.gov.in",
    "npci.org.in",
    "mahadiscom.in",
}

_MISLEADING_BRAND_TOKENS = (
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "pnb",
    "rbi",
    "paytm",
    "phonepe",
    "gpay",
    "upi",
    "kyc",
    "aadhaar",
    "uidai",
    "cbi",
    "police",
    "trai",
    "customs",
    "mahavitaran",
    "msedcl",
    "pmkisan",
    "gov-in",
    "verify",
    "login",
    "secure",
    "update",
)

# Indicator-specific deterministic regexes.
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

# Protective/advisory negation patterns (distinct from scammer secrecy like "never tell family").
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

# Local PII masking helpers (run before sending to Gemini if requested by user).
_AADHAAR_RE = re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b")
_CARD_OR_ACCOUNT_RE = re.compile(r"\b(?:\d[\s-]?){13,19}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.IGNORECASE)
_OTP_PIN_CONTEXT_RE = re.compile(
    r"\b(otp|pin|cvv|password|mpin|upi\s*pin)\s*(?:is|:|=|-)?\s*\d{4,8}\b",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def defang_url(url: str) -> str:
    """Convert any URL or domain string into non-clickable defanged plain text."""
    text = (url or "").strip()
    if not text:
        return ""
    text = re.sub(r"^https://", "hxxps://", text, flags=re.IGNORECASE)
    text = re.sub(r"^http://", "hxxp://", text, flags=re.IGNORECASE)
    text = text.replace(".", "[.]")
    return text


def redact_sensitive_patterns(text: str) -> tuple[str, list[str]]:
    """Mask obvious personal/financial identifiers locally before sending text to Gemini."""
    redacted = text
    applied: list[str] = []

    if _OTP_PIN_CONTEXT_RE.search(redacted):
        redacted = _OTP_PIN_CONTEXT_RE.sub(r"\1 [REDACTED_CODE]", redacted)
        applied.append("OTP/PIN/CVV-like numbers")

    if _CARD_OR_ACCOUNT_RE.search(redacted):
        redacted = _CARD_OR_ACCOUNT_RE.sub("[REDACTED_ACCOUNT_OR_CARD]", redacted)
        applied.append("13-19 digit card/account numbers")

    if _AADHAAR_RE.search(redacted):
        redacted = _AADHAAR_RE.sub("[REDACTED_12_DIGIT_ID]", redacted)
        applied.append("12-digit Aadhaar-like numbers")

    if _PAN_RE.search(redacted):
        redacted = _PAN_RE.sub("[REDACTED_PAN]", redacted)
        applied.append("PAN-like identifiers")

    if _EMAIL_RE.search(redacted):
        redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
        applied.append("email addresses")

    return redacted, applied


def extract_local_urls(text: str) -> list[str]:
    """Extract URL-like substrings locally without ever connecting to them."""
    seen: list[str] = []
    for match in _URL_PATTERN.findall(text or ""):
        cleaned = match.rstrip(".,;:!?)")
        if cleaned and cleaned not in seen:
            seen.append(cleaned)
    return seen


def _is_obfuscated_ip(hostname: str) -> bool:
    """Detect standard IPv4/IPv6 or integer/hex/octal IP hostnames offline."""
    host = hostname.strip("[]")
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Single decimal integer IP (e.g., 2130706433) or hex IP (0x7f000001)
    if re.fullmatch(r"(?:\d+|0x[0-9a-f]+)", host, re.IGNORECASE):
        return True
    # Dotted octal/hex segments like 0177.0.0.1 or 0x7f.0.0.1
    parts = host.split(".")
    if len(parts) == 4 and all(
        re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]+|\d+)", p, re.IGNORECASE) for p in parts
    ):
        return True
    return False


def _is_official_domain(hostname: str) -> bool:
    """Check whether hostname belongs to a known official Indian banking/gov domain."""
    host = hostname.lower().strip(".")
    if host.endswith(".gov.in") or host.endswith(".nic.in"):
        return True
    return any(host == dom or host.endswith("." + dom) for dom in _OFFICIAL_BRAND_DOMAINS)


def inspect_url(raw_url: str) -> URLInspectionResult:
    """Perform offline structural inspection on a URL using urllib.parse and stdlib only."""
    cleaned = (raw_url or "").strip()
    defanged = defang_url(cleaned)
    flags: list[str] = []

    # Normalize defanged scheme locally only for urllib.parse inspection (never requested!).
    candidate = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    candidate = re.sub(r"^hxxp://", "http://", candidate, flags=re.IGNORECASE)
    candidate = candidate.replace("[.]", ".")
    if re.match(r"^www\.", candidate, re.IGNORECASE):
        candidate = "http://" + candidate
    elif "://" not in candidate and candidate:
        candidate = "http://" + candidate

    hostname: str | None = None
    is_ip = False
    is_shortener = False
    has_creds = False
    has_encoding_or_unicode = False
    has_misleading = False
    is_malformed = False

    try:
        parsed = urlsplit(candidate)
        netloc = parsed.netloc
        # Force port parsing check to detect malformed port numbers.
        _ = parsed.port
        hostname = parsed.hostname
    except ValueError:
        is_malformed = True
        flags.append("Malformed URL syntax or invalid port/bracket structure.")
        # Best-effort offline authority extraction without crashing.
        after_scheme = candidate.split("://", 1)[-1]
        netloc = after_scheme.split("/", 1)[0]
        host_part = netloc.rsplit("@", 1)[-1]
        hostname = host_part.split(":", 1)[0].lower() if host_part else None

    if not hostname:
        is_malformed = True
        if "Malformed URL syntax or invalid port/bracket structure." not in flags:
            flags.append("Missing or unreadable hostname in URL.")

    # Check embedded credentials or '@' authority trick.
    if "@" in netloc or (not is_malformed and (parsed.username is not None or parsed.password is not None)):  # type: ignore[possibly-undefined]
        has_creds = True
        flags.append("Contains embedded username/password or '@' syntax that can disguise the real destination.")

    if "\\" in candidate:
        is_malformed = True
        flags.append("Contains backslash '\\' characters which can cause misleading URL parsing.")

    if hostname:
        host_lower = hostname.lower().strip(".")
        if _is_obfuscated_ip(host_lower):
            is_ip = True
            flags.append("Uses a raw or obfuscated IP address instead of an official domain name.")

        if any(host_lower == s or host_lower.endswith("." + s) for s in _SHORTENER_DOMAINS):
            is_shortener = True
            flags.append("Uses a URL shortener that hides the true destination website.")

        # Unicode / Punycode / Percent-encoding checks.
        if "xn--" in host_lower or any(ord(ch) > 127 for ch in cleaned):
            has_encoding_or_unicode = True
            flags.append("Contains Punycode ('xn--') or non-ASCII Unicode characters (homoglyph lookalike risk).")

    percent_matches = re.findall(r"%[0-9a-fA-F]{2}", cleaned)
    if "%" in (hostname or "") or len(percent_matches) >= 3 or any(
        tok.lower() in cleaned.lower() for tok in ("%40", "%2e", "%2f", "%5c", "%00")
    ):
        has_encoding_or_unicode = True
        flags.append("Contains unusual percent-encoding ('%xx') that may obscure the URL structure.")

    # Misleading hostname structure checks.
    if hostname and not is_ip and not _is_official_domain(hostname):
        host_lower = hostname.lower()
        labels = [lbl for lbl in host_lower.split(".") if lbl]
        matched_brands = [tok for tok in _MISLEADING_BRAND_TOKENS if tok in host_lower]
        if matched_brands:
            has_misleading = True
            flags.append(
                f"Non-official domain contains sensitive brand/action terms ({', '.join(matched_brands[:3])})."
            )
        if len(labels) >= 4:
            has_misleading = True
            flags.append("Uses unusually deep subdomain nesting (common in lookalike links).")
        if any(sub in host_lower for sub in (".co.in.", ".gov.in.", ".org.in.", ".sbi.", ".com.")):
            has_misleading = True
            flags.append("Embeds an official-looking domain segment as a deceptive subdomain.")

    return URLInspectionResult(
        defanged_url=defanged,
        hostname=hostname,
        is_ip_address=is_ip,
        is_shortener=is_shortener,
        has_embedded_credentials=has_creds,
        has_unusual_encoding_or_unicode=has_encoding_or_unicode,
        has_misleading_structure=has_misleading,
        is_malformed=is_malformed,
        structural_flags=flags,
    )


def inspect_urls_in_text(text: str, extra_urls: list[str] | None = None) -> list[URLInspectionResult]:
    """Extract and structurally inspect all URLs offline (never fetching or resolving)."""
    candidates: list[str] = []
    for url in [*(extra_urls or []), *extract_local_urls(text or "")]:
        cleaned = (url or "").strip()
        if cleaned and cleaned not in candidates:
            candidates.append(cleaned)

    seen_defanged: set[str] = set()
    results: list[URLInspectionResult] = []
    for url in candidates:
        inspected = inspect_url(url)
        if inspected.defanged_url and inspected.defanged_url not in seen_defanged:
            seen_defanged.add(inspected.defanged_url)
            results.append(inspected)
    return results


def _split_clauses(text: str) -> list[str]:
    """Split text into sentence/line clauses for negation-aware local matching."""
    return [c.strip() for c in re.split(r"[.!?\n;]+", text or "") if c.strip()]


def is_protective_negated_clause(clause: str) -> bool:
    """Return True when a clause is a protective warning (e.g., 'never share your OTP')."""
    return bool(_PROTECTIVE_NEGATION_RE.search(clause or ""))


def _normalize_for_match(text: str) -> str:
    """Normalize whitespace and casing for quote validation against source inputs."""
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def validate_evidence_quote(quote: str, corpus: str) -> bool:
    """Verify whether a Gemini-quoted excerpt actually appears in the user-provided corpus."""
    norm_quote = _normalize_for_match(quote).strip("\"'`.,:;!?")
    norm_corpus = _normalize_for_match(corpus)
    if len(norm_quote) < 4 or not norm_corpus:
        return False

    if norm_quote in norm_corpus:
        return True

    # Allow minor punctuation/currency differences only if significant words match strongly.
    quote_tokens = [
        tok for tok in re.findall(r"[a-z0-9\u0900-\u097f]+", norm_quote) if len(tok) >= 3
    ]
    if len(quote_tokens) < 2:
        return False

    corpus_tokens = set(re.findall(r"[a-z0-9\u0900-\u097f]+", norm_corpus))
    matched = sum(1 for tok in quote_tokens if tok in corpus_tokens)
    return (matched / len(quote_tokens)) >= 0.8 and matched >= 2


def _map_indicator_to_key(indicator: SuspiciousIndicator) -> str | None:
    """Map a Gemini indicator to one of the 7 canonical weighted risk categories."""
    blob = f"{indicator.category} {indicator.title} {indicator.evidence_quote}".lower()
    if any(k in blob for k in ("otp", "pin", "password", "cvv", "mpin", "credential")):
        return "otp_pin_password_request"
    if any(k in blob for k in ("digital arrest", "arrest", "warrant", "police", "cbi", "legal", "jail", "court")):
        return "arrest_or_legal_threat"
    if any(k in blob for k in ("remote", "anydesk", "teamviewer", "quicksupport", "rustdesk", "screen shar", ".apk", "install app")):
        return "remote_access_app_request"
    if any(k in blob for k in ("payment", "upi", "qr", "transfer", "deposit", "fee", "fine", "penalty", "pay")):
        return "immediate_payment_demand"
    if any(k in blob for k in ("url", "link", "http", "hxxp", "domain", "website", "shortener")):
        return "suspicious_url_characteristics"
    if any(k in blob for k in ("urgen", "immediate", "deadline", "suspend", "block", "freeze", "threat", "fear", "last warning")):
        return "artificial_urgency"
    if any(k in blob for k in ("reward", "lottery", "prize", "jackpot", "winner", "bonus", "kbc", "won")):
        return "unsolicited_reward"
    return None


def detect_deterministic_flags(text: str) -> list[str]:
    """Identify objective non-negated local text patterns without making external requests."""
    flags: list[str] = []
    if not text:
        return flags

    active_clauses = [c for c in _split_clauses(text) if not is_protective_negated_clause(c)]
    active_text = "\n".join(active_clauses)

    url_inspections = inspect_urls_in_text(text)
    if url_inspections:
        flags.append(f"Contains {len(url_inspections)} web link(s) — inspected structurally offline only.")
        for ui in url_inspections:
            for sflag in ui.structural_flags:
                if sflag not in flags:
                    flags.append(f"[{ui.defanged_url}] {sflag}")

    if _OTP_PIN_PASS_REQUEST_RE.search(active_text):
        flags.append("Requests sensitive credentials (OTP, PIN, CVV, or password).")
    if _ARREST_LEGAL_THREAT_RE.search(active_text):
        flags.append("Contains police, agency, warrant, or 'digital arrest' intimidation terms.")
    if _IMMEDIATE_PAYMENT_DEMAND_RE.search(active_text):
        flags.append("Contains immediate payment, fee, fine, UPI, or QR transfer demand.")
    if _REMOTE_APP_REQUEST_RE.search(active_text):
        flags.append("Requests installing remote-access / screen-sharing apps or .apk files.")
    if _ARTIFICIAL_URGENCY_RE.search(active_text):
        flags.append("Uses artificial urgency or threat of immediate blocking/disconnection.")
    if _UNSOLICITED_REWARD_RE.search(active_text):
        flags.append("Mentions unsolicited lottery, prize, jackpot, or guaranteed reward.")

    return flags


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
    active_weights = {**DEFAULT_INDICATOR_WEIGHTS, **(dict(weights) if weights else {})}

    # Only include screenshot/audio text when the user has explicitly confirmed it.
    # Unconfirmed AI-extracted text is NOT part of the evidence corpus until reviewed.
    if screenshot_confirmed:
        # Prefer user-corrected text; fall back to AI-extracted only after confirmation.
        effective_screenshot_text = (
            confirmed_screenshot_text
            if confirmed_screenshot_text is not None
            else (assessment.extracted_screenshot_text or "")
        )
    else:
        effective_screenshot_text = ""

    if audio_confirmed:
        effective_audio_transcript = (
            confirmed_audio_transcript
            if confirmed_audio_transcript is not None
            else (assessment.audio_transcript or "")
        )
    else:
        effective_audio_transcript = ""

    corpus_parts = [raw_message or ""]
    if effective_screenshot_text.strip():
        corpus_parts.append(effective_screenshot_text)
    if effective_audio_transcript.strip():
        corpus_parts.append(effective_audio_transcript)
    combined_corpus = "\n".join(p for p in corpus_parts if p.strip())

    # Separate negated/advisory clauses so legitimate warnings ("Never share your OTP") are not penalized.
    negation_notes: list[str] = []
    non_negated_clauses: list[str] = []
    for clause in _split_clauses(combined_corpus):
        if is_protective_negated_clause(clause):
            snippet = clause[:80] + ("..." if len(clause) > 80 else "")
            negation_notes.append(
                f"Ignored protective/negated advisory clause: '{snippet}'"
            )
        else:
            non_negated_clauses.append(clause)
    non_negated_corpus = "\n".join(non_negated_clauses)

    # 1. Deterministic text/OCR/transcript checks (only on non-negated clauses).
    det_matches: dict[str, str] = {}
    regex_map: list[tuple[str, re.Pattern[str]]] = [
        ("otp_pin_password_request", _OTP_PIN_PASS_REQUEST_RE),
        ("arrest_or_legal_threat", _ARREST_LEGAL_THREAT_RE),
        ("immediate_payment_demand", _IMMEDIATE_PAYMENT_DEMAND_RE),
        ("remote_access_app_request", _REMOTE_APP_REQUEST_RE),
        ("artificial_urgency", _ARTIFICIAL_URGENCY_RE),
        ("unsolicited_reward", _UNSOLICITED_REWARD_RE),
    ]
    for key, pattern in regex_map:
        m = pattern.search(non_negated_corpus)
        if m:
            det_matches[key] = m.group(0).strip()

    # 2. Offline URL structural inspection.
    # Gemini-reported links are only included when they can be verified against the confirmed corpus.
    # This prevents awarding URL risk points for AI-hallucinated links.
    verified_gemini_links: list[str] = []
    for link in (assessment.suspicious_links or []):
        link_stripped = (link or "").strip()
        if link_stripped and validate_evidence_quote(link_stripped, combined_corpus):
            verified_gemini_links.append(link_stripped)

    url_inspections = inspect_urls_in_text(
        combined_corpus,
        extra_urls=verified_gemini_links,
    )
    flagged_urls = [
        ui for ui in url_inspections if ui.structural_flags or not _is_official_domain(ui.hostname or "")
    ]
    if flagged_urls:
        sample = flagged_urls[0]
        detail = "; ".join(sample.structural_flags) if sample.structural_flags else "Non-official link"
        det_matches["suspicious_url_characteristics"] = f"{sample.defanged_url} ({detail})"

    # 3. Validate Gemini indicators strictly against non-negated corpus (reject hallucinations/negations).
    validated_gemini: list[SuspiciousIndicator] = []
    rejected_gemini: list[SuspiciousIndicator] = []
    gemini_matches: dict[str, str] = {}

    for ind in assessment.indicators:
        quote_valid = validate_evidence_quote(ind.evidence_quote, combined_corpus)
        quote_in_non_negated = validate_evidence_quote(ind.evidence_quote, non_negated_corpus)

        # Allow visual-only screenshot observations if screenshot was confirmed & non-empty.
        is_visual_only = (
            ind.source == "screenshot"
            and screenshot_confirmed
            and bool(assessment.screenshot_visual_observations)
            and any(
                validate_evidence_quote(ind.evidence_quote, obs)
                for obs in assessment.screenshot_visual_observations
            )
        )

        if (quote_valid and quote_in_non_negated) or is_visual_only:
            validated_gemini.append(ind)
            mapped_key = _map_indicator_to_key(ind)
            if mapped_key and mapped_key not in gemini_matches:
                gemini_matches[mapped_key] = ind.evidence_quote
        else:
            rejected_gemini.append(ind)

    # 4. Compute capped, deduplicated score (each indicator counted at most once).
    triggered_items: list[TriggeredRuleScore] = []
    total_score = 0
    for key, weight in active_weights.items():
        in_det = key in det_matches
        in_gem = key in gemini_matches
        if not (in_det or in_gem):
            continue
        if in_det and in_gem:
            basis = "both"
            excerpt = det_matches[key]
        elif in_det:
            basis = "deterministic_text"
            excerpt = det_matches[key]
        else:
            basis = "validated_gemini_evidence"
            excerpt = gemini_matches[key]

        total_score += max(0, int(weight))
        triggered_items.append(
            TriggeredRuleScore(
                indicator_key=key,
                label=INDICATOR_LABELS.get(key, key),
                weight=int(weight),
                source_basis=basis,  # type: ignore[arg-type]
                evidence_excerpt=excerpt,
            )
        )

    capped_score = max(0, min(total_score, 100))

    # 5. Map score to the 3 official risk categories.
    if capped_score >= 70:
        risk_level: RiskLevelLabel = "High risk"
    elif capped_score >= 40:
        risk_level = "Elevated risk"
    else:
        risk_level = "Limited indicators"

    # 6. Determine whether evidence is insufficient.
    insufficient_reasons: list[str] = []
    if not triggered_items and not validated_gemini:
        insufficient_reasons.append("No verified risk indicators matched in the submitted input.")
    if assessment.suspected_category == ScamCategory.OTHER_OR_INSUFFICIENT and capped_score < 40:
        insufficient_reasons.append("Message lacks specific verifiable fraud indicators.")
    if not screenshot_confirmed and "screenshot" in assessment.sources_analyzed and not raw_message.strip():
        insufficient_reasons.append("Screenshot reading has not yet been confirmed by the user.")
    if not audio_confirmed and "audio" in assessment.sources_analyzed and not raw_message.strip():
        insufficient_reasons.append("Audio transcript has not yet been confirmed by the user.")
    if assessment.unclear_speech_flags and capped_score < 40:
        insufficient_reasons.append("Audio contained unclear or muffled speech.")

    insufficient_evidence = bool(insufficient_reasons) and capped_score < 40
    insufficient_reason_text = " ".join(insufficient_reasons) if insufficient_evidence else None

    flags = detect_deterministic_flags(non_negated_corpus)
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

    distinction_notice = (
        "Important Notice — Heuristic Warning-Sign Score, Not Proof: "
        "This score reflects transparent, rule-based warning signs verified against your input; "
        "it is NOT a verified probability of fraud or legal proof. A 'Limited indicators' or "
        "'Insufficient evidence' result NEVER means a communication is safe — always verify independently."
    )

    return RiskAssessmentResult(
        risk_level=risk_level,
        risk_score=capped_score,
        insufficient_evidence=insufficient_evidence,
        insufficient_evidence_reason=insufficient_reason_text,
        triggered_indicators=triggered_items,
        validated_gemini_indicators=validated_gemini,
        rejected_unverified_indicators=rejected_gemini,
        negation_context_notes=negation_notes,
        url_inspections=url_inspections,
        deterministic_flags=flags,
        distinction_notice=distinction_notice,
        defanged_links=[ui.defanged_url for ui in url_inspections],
        assessment=assessment,
    )
