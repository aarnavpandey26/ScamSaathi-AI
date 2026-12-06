"""Offline structural URL inspection and defanging utilities (never fetches or resolves URLs)."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from schemas import URLInspectionResult

_URL_PATTERN = re.compile(r"(?:https?://|hxxps?://|www\.)[^\s<>\"'\)\]]+", re.IGNORECASE)
_HTTPS_SCHEME_RE = re.compile(r"^https://", re.IGNORECASE)
_HTTP_SCHEME_RE = re.compile(r"^http://", re.IGNORECASE)
_HXXPS_SCHEME_RE = re.compile(r"^hxxps://", re.IGNORECASE)
_HXXP_SCHEME_RE = re.compile(r"^hxxp://", re.IGNORECASE)
_WWW_PREFIX_RE = re.compile(r"^www\.", re.IGNORECASE)
_PERCENT_RE = re.compile(r"%[0-9a-fA-F]{2}")
_OBFUSCATED_IP_SINGLE_RE = re.compile(r"(?:\d+|0x[0-9a-f]+)", re.IGNORECASE)
_OBFUSCATED_IP_SEG_RE = re.compile(r"(?:0x[0-9a-f]+|0[0-7]+|\d+)", re.IGNORECASE)

_SHORTENER_DOMAINS = frozenset({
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
})

_OFFICIAL_BRAND_DOMAINS = frozenset({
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
})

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
_DECEPTIVE_SUBDOMAIN_SEGMENTS = (".co.in.", ".gov.in.", ".org.in.", ".sbi.", ".com.")
_SUSPICIOUS_PERCENT_TOKENS = ("%40", "%2e", "%2f", "%5c", "%00")


def defang_url(url: str) -> str:
    """Convert any URL or domain string into non-clickable defanged plain text."""
    text = (url or "").strip()
    if not text:
        return ""
    text = _HTTPS_SCHEME_RE.sub("hxxps://", text)
    text = _HTTP_SCHEME_RE.sub("hxxp://", text)
    return text.replace(".", "[.]")


def extract_local_urls(text: str) -> list[str]:
    """Extract unique URL-like substrings locally without ever connecting to them."""
    if not text:
        return []
    seen_set: set[str] = set()
    urls: list[str] = []
    for match in _URL_PATTERN.findall(text):
        cleaned = match.rstrip(".,;:!?)")
        if cleaned and cleaned not in seen_set:
            seen_set.add(cleaned)
            urls.append(cleaned)
    return urls


def is_obfuscated_ip(hostname: str) -> bool:
    """Detect IPv4/IPv6 or integer/hex/octal IP hostnames offline."""
    host = hostname.strip("[]")
    if not host or not (host[0].isdigit() or ":" in host):
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if _OBFUSCATED_IP_SINGLE_RE.fullmatch(host):
        return True
    parts = host.split(".")
    return len(parts) == 4 and all(_OBFUSCATED_IP_SEG_RE.fullmatch(p) for p in parts)


def is_official_domain(hostname: str) -> bool:
    """Check whether hostname belongs to a known official Indian banking or gov domain."""
    host = hostname.lower().strip(".")
    if host.endswith((".gov.in", ".nic.in")):
        return True
    return host in _OFFICIAL_BRAND_DOMAINS or any(
        host.endswith("." + dom) for dom in _OFFICIAL_BRAND_DOMAINS
    )


def _normalize_candidate(cleaned: str) -> str:
    """Normalize defanged or schemeless URL strings locally for urllib.parse."""
    candidate = _HXXPS_SCHEME_RE.sub("https://", cleaned)
    candidate = _HXXP_SCHEME_RE.sub("http://", candidate).replace("[.]", ".")
    if _WWW_PREFIX_RE.match(candidate) or ("://" not in candidate and candidate):
        return "http://" + candidate
    return candidate


def _parse_candidate_authority(candidate: str) -> tuple[str | None, bool, bool, list[str]]:
    """Parse URL authority offline via urllib.parse, catching malformed ports/brackets."""
    flags: list[str] = []
    is_malformed = False
    try:
        parsed = urlsplit(candidate)
        netloc = parsed.netloc
        _ = parsed.port
        hostname = parsed.hostname
        has_creds = "@" in netloc or parsed.username is not None or parsed.password is not None
    except ValueError:
        is_malformed = True
        flags.append("Malformed URL syntax or invalid port/bracket structure.")
        netloc = candidate.split("://", 1)[-1].split("/", 1)[0]
        has_creds = "@" in netloc
        host_part = netloc.rsplit("@", 1)[-1]
        hostname = host_part.split(":", 1)[0].lower() if host_part else None

    if not hostname:
        is_malformed = True
        if not flags:
            flags.append("Missing or unreadable hostname in URL.")
    if has_creds:
        flags.append(
            "Contains embedded username/password or '@' syntax that can disguise the real destination."
        )
    if "\\" in candidate:
        is_malformed = True
        flags.append("Contains backslash '\\' characters which can cause misleading URL parsing.")
    return hostname, is_malformed, has_creds, flags


def _check_encoding_flags(cleaned: str, host_lower: str) -> tuple[bool, list[str]]:
    """Detect punycode, non-ASCII Unicode, or unusual percent-encoding in URL."""
    flags: list[str] = []
    has_unicode = ("xn--" in host_lower) or any(ord(ch) > 127 for ch in cleaned)
    if has_unicode:
        flags.append(
            "Contains Punycode ('xn--') or non-ASCII Unicode characters (homoglyph lookalike risk)."
        )

    cleaned_lower = cleaned.lower()
    has_pct = (
        "%" in host_lower
        or len(_PERCENT_RE.findall(cleaned)) >= 3
        or any(tok in cleaned_lower for tok in _SUSPICIOUS_PERCENT_TOKENS)
    )
    if has_pct:
        flags.append("Contains unusual percent-encoding ('%xx') that may obscure the URL structure.")
    return (has_unicode or has_pct), flags


def _check_misleading_host(host_lower: str) -> tuple[bool, list[str]]:
    """Flag non-official domains containing banking/gov brand terms or deceptive nesting."""
    flags: list[str] = []
    matched_brands = [tok for tok in _MISLEADING_BRAND_TOKENS if tok in host_lower]
    if matched_brands:
        flags.append(
            f"Non-official domain contains sensitive brand/action terms ({', '.join(matched_brands[:3])})."
        )
    if host_lower.count(".") >= 3:
        flags.append("Uses unusually deep subdomain nesting (common in lookalike links).")
    if any(sub in host_lower for sub in _DECEPTIVE_SUBDOMAIN_SEGMENTS):
        flags.append("Embeds an official-looking domain segment as a deceptive subdomain.")
    return bool(flags), flags


def inspect_url(raw_url: str) -> URLInspectionResult:
    """Perform offline structural inspection on a URL using urllib.parse and stdlib only."""
    cleaned = (raw_url or "").strip()
    defanged = defang_url(cleaned)
    candidate = _normalize_candidate(cleaned)

    hostname, is_malformed, has_creds, flags = _parse_candidate_authority(candidate)
    host_lower = hostname.lower().strip(".") if hostname else ""

    is_ip = bool(host_lower and is_obfuscated_ip(host_lower))
    if is_ip:
        flags.append("Uses a raw or obfuscated IP address instead of an official domain name.")

    is_shortener = bool(
        host_lower
        and (
            host_lower in _SHORTENER_DOMAINS
            or any(host_lower.endswith("." + s) for s in _SHORTENER_DOMAINS)
        )
    )
    if is_shortener:
        flags.append("Uses a URL shortener that hides the true destination website.")

    has_encoding, enc_flags = _check_encoding_flags(cleaned, host_lower)
    flags.extend(enc_flags)

    has_misleading = False
    if host_lower and not is_ip and not is_official_domain(host_lower):
        has_misleading, mislead_flags = _check_misleading_host(host_lower)
        flags.extend(mislead_flags)

    return URLInspectionResult(
        defanged_url=defanged,
        hostname=hostname,
        is_ip_address=is_ip,
        is_shortener=is_shortener,
        has_embedded_credentials=has_creds,
        has_unusual_encoding_or_unicode=has_encoding,
        has_misleading_structure=has_misleading,
        is_malformed=is_malformed,
        structural_flags=flags,
    )


def inspect_urls_in_text(
    text: str, extra_urls: list[str] | None = None
) -> list[URLInspectionResult]:
    """Extract and structurally inspect all unique URLs offline (never fetching or resolving)."""
    seen_raw: set[str] = set()
    seen_defanged: set[str] = set()
    results: list[URLInspectionResult] = []

    for url in (*(extra_urls or ()), *extract_local_urls(text)):
        cleaned = (url or "").strip()
        if not cleaned or cleaned in seen_raw:
            continue
        seen_raw.add(cleaned)
        inspected = inspect_url(cleaned)
        if inspected.defanged_url and inspected.defanged_url not in seen_defanged:
            seen_defanged.add(inspected.defanged_url)
            results.append(inspected)
    return results
