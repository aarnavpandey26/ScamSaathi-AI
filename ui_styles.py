"""Design tokens, CSS stylesheet, HTML escaping, and text sanitization helpers."""

from __future__ import annotations

import html
import re

from url_inspector import defang_url

C_BG = "#080F1C"
C_CARD = "#111B2C"
C_BORDER = "#1E2D42"
C_EMERALD = "#34D399"
C_BTN_DARK = "#047857"
C_RED = "#EF4444"
C_AMBER = "#F59E0B"
C_TEXT = "#F1F5F9"
C_MUTED = "#94A3B8"
C_BANNER_SUB = "#D1FAE5"

_ANY_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'\)\]]+", re.IGNORECASE)

SOURCE_BADGE: dict[str, str] = {
    "text": "📝 Text",
    "screenshot": "🖼️ Screenshot",
    "audio": "🎙️ Audio",
    "cross_source": "🔀 Cross-Source",
}

PRIORITY_BADGE: dict[str, tuple[str, str, str]] = {
    "IMMEDIATE": ("🔴", "IMMEDIATE", C_RED),
    "URGENT": ("🟠", "URGENT", C_AMBER),
    "PRECAUTIONARY": ("🔵", "PRECAUTIONARY", "#60A5FA"),
}

# Static CSS string — zero user-supplied data interpolated.
APP_CSS = f"""
<style>
html, body, [data-testid="stAppViewContainer"] {{
    background-color: {C_BG} !important;
    font-family: "Inter", "Segoe UI", system-ui, sans-serif;
}}
h1 {{ font-size: 2rem !important; font-weight: 800 !important; letter-spacing: -0.5px; }}
h2 {{ font-size: 1.35rem !important; font-weight: 700 !important; color: {C_TEXT}; }}
h3 {{ font-size: 1.1rem !important; font-weight: 600 !important; color: {C_TEXT}; }}
[data-testid="stSidebar"] {{ background-color: {C_CARD} !important; border-right: 1px solid {C_BORDER}; }}
[data-testid="stSidebar"] .stMarkdown p {{ color: {C_MUTED}; font-size: 0.88rem; }}
[data-testid="stMetric"] {{ background: {C_CARD}; border: 1px solid {C_BORDER}; border-radius: 12px; padding: 14px 18px !important; }}
[data-testid="stMetricLabel"] {{ color: {C_MUTED} !important; font-size: 0.78rem !important; text-transform: uppercase; letter-spacing: 0.5px; }}
[data-testid="stMetricValue"] {{ color: {C_TEXT} !important; font-size: 1.15rem !important; font-weight: 700; }}
[data-testid="stVerticalBlockBorderWrapper"] > div {{ background: {C_CARD} !important; border: 1px solid {C_BORDER} !important; border-radius: 12px !important; padding: 14px 18px !important; }}
[data-testid="stTabs"] [role="tab"] {{ font-size: 0.95rem; font-weight: 600; padding: 10px 20px; border-radius: 8px 8px 0 0; color: {C_MUTED}; }}
[data-testid="stTabs"] [role="tab"][aria-selected="true"] {{ color: {C_EMERALD} !important; border-bottom: 2px solid {C_EMERALD} !important; }}
[data-testid="stButton"] > button[kind="primary"], [data-testid="stFormSubmitButton"] > button[kind="primary"] {{
    background: linear-gradient(135deg, {C_BTN_DARK}, #065F46) !important;
    color: #FFFFFF !important; border: none !important; border-radius: 10px !important;
    font-weight: 700 !important; font-size: 1rem !important; padding: 12px 24px !important;
}}
[data-testid="stButton"] > button:not([kind="primary"]) {{
    background: {C_CARD} !important; color: {C_TEXT} !important;
    border: 1px solid {C_BORDER} !important; border-radius: 10px !important; font-weight: 600 !important;
}}
[data-testid="stExpander"] {{ background: {C_CARD} !important; border: 1px solid {C_BORDER} !important; border-radius: 10px !important; margin-bottom: 8px; }}
[data-testid="stExpander"] summary {{ font-weight: 600; color: {C_TEXT}; padding: 10px 16px; }}
[data-testid="stTextInput"] input, [data-testid="stTextArea"] textarea {{
    background: {C_BG} !important; border: 1px solid {C_BORDER} !important;
    border-radius: 8px !important; color: {C_TEXT} !important; font-size: 0.97rem;
}}
[data-testid="stSelectbox"] > div {{ background: {C_BG} !important; border: 1px solid {C_BORDER} !important; border-radius: 8px !important; }}
[data-testid="stFileUploader"] {{ background: {C_CARD} !important; border: 1px dashed {C_BORDER} !important; border-radius: 10px !important; padding: 8px; }}
[data-testid="stCheckbox"] label {{ font-size: 1.05rem !important; font-weight: 500; color: {C_TEXT}; }}
[data-testid="stAlert"] {{ border-radius: 10px !important; font-size: 0.97rem; }}
[data-testid="stCode"] {{ background: #0A1628 !important; border: 1px solid {C_BORDER}; border-radius: 8px; font-size: 0.88rem; }}
.stCaption, [data-testid="stCaptionContainer"] p {{ color: {C_MUTED} !important; font-size: 0.84rem !important; }}
.score-bar-wrap {{ background: {C_BORDER}; border-radius: 999px; height: 14px; margin: 8px 0 4px; overflow: hidden; }}
.score-bar-fill {{ height: 14px; border-radius: 999px; transition: width 0.4s ease; }}
.simple-mode-text {{ font-size: 1.22rem !important; line-height: 1.75 !important; color: {C_TEXT}; }}
hr {{ border-color: {C_BORDER} !important; margin: 20px 0; }}
</style>
"""


def html_escape(text: str) -> str:
    """HTML-escape any string before interpolating into unsafe_allow_html blocks."""
    return html.escape(str(text or ""), quote=True)


def sanitize_untrusted_text(text: str) -> str:
    """Defang URLs and escape markdown-link syntax in untrusted / LLM-extracted strings."""
    if not text:
        return ""
    defanged = _ANY_URL_RE.sub(lambda m: defang_url(m.group(0)), text)
    return defanged.replace("[", "\\[").replace("]", "\\]")


def score_color(score: int) -> str:
    """Return hex accent color corresponding to heuristic score band."""
    return C_RED if score >= 70 else (C_AMBER if score >= 40 else C_EMERALD)


def risk_icon(level: str) -> str:
    """Return status emoji icon for the given risk category."""
    return {"High risk": "🔴", "Elevated risk": "🟠", "Limited indicators": "🟢"}.get(level, "⚪")
