# 🛡️ ScamSaathi AI

**From suspicious messages to immediate protective action.**

ScamSaathi AI is a Python + Streamlit cybersecurity triage assistant built for senior citizens and digitally inexperienced users in India. It converts suspicious SMS, WhatsApp messages, emails, screenshots, and voice recordings in **English, Hindi, Marathi, and Hinglish** into structured, evidence-linked risk assessments and personalised protective action workflows — all without saving any user data to disk.

Developed for the Google Antigravity Hackathon.

---

## Implemented Features

### Multimodal Input
- Paste suspicious text (SMS, WhatsApp, email, call description)
- Upload screenshots: PNG, JPG, JPEG — up to 3 files, 5 MB each
- Microphone recording (`st.audio_input`) or WAV/MP3 upload — up to 10 MB, 2 minutes
- All three modalities can be submitted together or separately
- Supported languages: English, Hindi (Devanagari and Romanised), Marathi, Hinglish

### Gemini AI Integration
- Uses the official `google-genai` SDK with structured JSON output via `response_schema=GeminiScamAssessment`
- Model: `gemini-3.5-flash` (configurable via `GEMINI_MODEL` in `.env`)
- Full multimodal prompt with inline image and audio `Part` objects
- Prompt-injection boundary: user content wrapped in `<UNTRUSTED_MESSAGE>` delimiters
- Graceful degradation when Gemini is unavailable: local deterministic rule engine continues working

### Scam Categories Detected
| Category | Description |
|---|---|
| Bank KYC phishing | Fake KYC update demands via SMS link or APK |
| Digital arrest | Fake CBI/police arrest threats over video call |
| UPI payment fraud | QR/collect-request tricks disguised as receiving money |
| Fake job offers | Work-from-home tasks requiring upfront registration fees |
| Lottery and reward scams | KBC/prize claims requiring processing fees |
| Investment scams | Guaranteed-return Telegram/WhatsApp schemes |
| Government impersonation | Fake electricity board, TRAI, or tax department messages |
| Other or insufficient evidence | Low-confidence or benign messages |

### Deterministic Risk Engine (`risk_engine.py`)
Seven independently-weighted indicators, each counted at most once, total capped at 100:

| Indicator | Weight |
|---|---|
| OTP, PIN or password request | 35 |
| Arrest or legal threat | 30 |
| Immediate payment demand | 25 |
| Remote-access application request | 25 |
| Suspicious URL characteristics | 20 |
| Artificial urgency | 15 |
| Unsolicited reward | 15 |

Risk levels: **High risk** (70–100) · **Elevated risk** (40–69) · **Limited indicators** (0–39)

The score is never described as a verified fraud probability. A "Limited indicators" result never implies a message is safe.

### Evidence Validation
- Gemini-quoted evidence is verified against the user-submitted corpus before scoring
- Hallucinated or negation-sourced indicators are rejected and listed separately
- Protective warnings ("Never share your OTP") are detected and excluded from scoring via negation regex
- Mixed messages containing both warnings and real threats are scored on the threats only
- Screenshot text and audio transcripts remain unconfirmed until the user explicitly reviews and ticks the confirmation checkbox
- Gemini-reported URLs are only scored when they appear in the confirmed corpus

### Offline URL Inspector
Offline structural analysis via Python `urllib.parse` — no network requests made:
- IP-address-based URLs (IPv4, IPv6, integer/hex/octal)
- URL shorteners (bit.ly, tinyurl.com, t.co, and 11 others)
- Misleading hostnames with banking/government brand tokens
- Punycode and non-ASCII Unicode (homoglyph risk)
- Embedded credentials / `@`-trick
- Unusual percent-encoding
- Malformed URLs (bad port, backslash, missing host)

All suspicious URLs are displayed as defanged plain text (`hxxps://bit[.]ly/...`). No URL is ever fetched, resolved, or opened.

### Trusted Protective Action Engine (`actions.py`)
- Rule-based protective action plan driven by user-reported exposure state
- Six exposure states: received message only · clicked link · shared sensitive info · installed app · transferred money · experiencing coercion
- Actions prioritised as IMMEDIATE / URGENT / PRECAUTIONARY
- Official Indian cyber-fraud helpline **1930** (24×7) and **cybercrime.gov.in** are permanently visible and are never replaced by AI-generated phone numbers or URLs
- Sources loaded from `trusted_sources.json` with hardcoded fallback; external overrides cannot change the official helpline or portal values

### Evidence Confirmation UI
- AI-extracted screenshot text pre-populated in an editable text area
- AI-generated audio transcript pre-populated in an editable text area
- Checkboxes default to unchecked for newly extracted media evidence
- "Apply Confirmation & Re-score" button re-runs deterministic scoring with the confirmed/corrected text

### Cybercrime Complaint Draft Generator (`complaint_generator.py`)
- Generates a structured complaint draft from `RiskAssessmentResult`, `UserExposureState`, and optional user-provided incident details
- Never invents financial amounts, dates, names, or reference numbers — all missing fields are explicitly labelled "NOT PROVIDED"
- User-confirmed vs. AI-extracted evidence is tagged throughout the draft
- Editable preview in the UI before downloading
- Downloadable as TXT and structured JSON
- Prominent disclaimer: draft is NOT submitted anywhere automatically

### Family Protection Mode
- Deterministic multilingual warning templates — no additional Gemini API call
- 8 scam categories × 4 languages = 32 templates plus a universal fallback
- Languages: English, Hindi, Marathi, Hinglish
- No `http://` or `https://` links in any template output
- Editable, copyable, and downloadable as TXT

### UI / UX
- Dark cybersecurity dashboard theme: `#080F1C` background, `#10B981` emerald accent
- Risk score gauge with colour-coded progress bar (red/amber/green)
- Metric cards, bordered containers, priority badge pills
- Simple Mode toggle for larger text — designed for senior citizens
- 7 synthetic Indian scam demo scenarios (text + one screenshot demo)
- Local sensitive-number masking (Aadhaar, PAN, card numbers, OTPs, emails)

---

## Project Structure

```
ScamSaathi-AI/
├── app.py                    # Streamlit UI orchestration and session/media state
├── ui_components.py          # Reusable Streamlit presentation components
├── ui_styles.py              # Design tokens, CSS, HTML escaping, and sanitization
├── risk_engine.py            # Deterministic risk scoring, evidence validator, negation
├── url_inspector.py          # Offline structural URL inspection & defanging
├── gemini_service.py         # google-genai SDK integration, client reuse, media validation
├── complaint_generator.py    # Complaint draft and family warning generators
├── actions.py                # Protection plans, cached trusted sources, synthetic demos
├── schemas.py                # Pydantic v2 models for all structured data
├── trusted_sources.json      # Hardcoded official Indian cyber-crime resources
├── test_scamsaathi.py        # Automated unit & regression test suite (58 tests)
├── OPTIMIZATION_REPORT.md    # Baseline, optimization, and refactoring report
├── requirements.txt          # Python dependencies
├── .env.example              # Environment variable template (no secrets)
├── .gitignore                # Excludes .env, .venv, __pycache__, secrets
├── .streamlit/
│   └── config.toml           # Dark theme, font, disable usage stats
└── README.md
```

---

## Test Results

Automated test suite: **58 tests, 58 passed, 0 failed, 0 errors**

```
python -m unittest discover -v
...
Ran 58 tests in ~2–3s
OK
```

| Test Class | Tests | Coverage |
|---|---|---|
| `TestRiskEngineScoring` | 7 | Weights, cap, deduplication, negation, hallucination rejection, mixed messages, screenshot confirmation |
| `TestOfflineURLInspection` | 6 | IP detection, shorteners, embedded creds, Punycode, misleading hostnames, malformed URLs |
| `TestTrustedActionEngine` | 8 | All 6 exposure states, emergency info without Gemini, priority order, trusted sources |
| `TestMediaLimits` | 2 | Oversized WAV rejection, invalid image rejection |
| `TestEvidenceValidationRegressions` | 8 | Unconfirmed screenshot/audio excluded, confirmation enables scoring, user corrections, hallucinated URLs, negation, visual-only observations |
| `TestComplaintGenerator` | 10 | Required sections, no fabrication, missing info detection, unconfirmed media tagging, JSON structure, download content, defanged links |
| `TestFamilyProtectionMode` | 9 | All 4 languages, all 8 categories, no clickable links, claimed-org injection, fallback for insufficient evidence |
| `TestPerformanceAndStateRegressions` | 8 | Immutable trusted-source cache, lazy corpus tokenization, URL reuse, bounded client reuse/cleanup, session media cache & eviction, duplicate-Analyze guard, lazy fallback, user-edited media in drafts |

---

## Setup

**Prerequisites:** Python 3.11+ · A valid Gemini API key from [Google AI Studio](https://aistudio.google.com/)

```powershell
# 1. Create and activate virtual environment (Windows PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# macOS / Linux
# python3 -m venv .venv && source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment
copy .env.example .env
# Edit .env and set:
#   GEMINI_API_KEY=your_actual_key
#   GEMINI_MODEL=gemini-3.5-flash

# 4. Run
streamlit run app.py
```

The app opens at `http://localhost:8501`. Gemini status is shown in the sidebar.

---

## Security Design

| Property | Implementation |
|---|---|
| No hardcoded secrets | API key loaded from `.env` only; sanitised from all error messages |
| `.env` excluded from Git | Listed in `.gitignore`; confirmed never committed |
| No credential collection | App never requests OTP, PIN, CVV, Aadhaar, or bank account numbers |
| Prompt-injection prevention | User input wrapped in `<UNTRUSTED_MESSAGE>` delimiters; treated as untrusted data, never executed |
| No URL fetching | All URL analysis is offline via `urllib.parse`; no DNS lookups or HTTP requests |
| Non-clickable suspicious links | All extracted URLs defanged before display; rendered in `st.code()` or plain text |
| HTML injection prevention | All user-derived and AI-derived strings passed through `html.escape()` before `unsafe_allow_html` interpolation |
| No disk persistence | All user text, screenshots, and audio remain in Streamlit session memory only |
| No automatic submissions | Complaint drafts are never transmitted; downloads are local only |
| AI output not over-claimed | Gemini outputs labelled as indicators, not proof; unverified quotes rejected from scoring |

---

## Limitations

- **Gemini availability:** The app depends on the Gemini API for AI analysis. When the API is under load (HTTP 503), only the local deterministic rule engine runs. During hackathon testing, `gemini-3.5-flash` returned 503 errors under load; the error-handling path was verified as working correctly.
- **OCR accuracy:** Screenshot text extraction depends on Gemini's OCR. Low-resolution or heavily compressed images may yield incomplete transcripts.
- **Audio transcription:** Short or muffled recordings may produce unclear transcripts. Unclear words are flagged but transcription quality is not guaranteed.
- **Language coverage:** The deterministic regex engine covers English and common Hinglish/Hindi/Marathi romanisation. Pure Devanagari script messages rely on Gemini for indicator extraction.
- **No real-time threat intelligence:** URL inspection is structural only — no WHOIS, DNS, or reputation database lookups are made.
- **Score is not proof:** The heuristic warning score is a rule-based indicator count, not a fraud probability. A low score never guarantees a message is safe.
- **Complaint draft is a starting point:** Generated complaints require human review and supplementation before filing.

---

## Official Indian Cyber Crime Resources

| Resource | Details |
|---|---|
| **National Cyber Crime Helpline** | Call **1930** (24×7, available across India) |
| **Online Complaint Portal** | [cybercrime.gov.in](https://cybercrime.gov.in/) |
| **RBI KYC Fraud Advisory** | [rbi.org.in – KYC Fraud Warning](https://www.rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=57244) |
| **RBI Consumer Awareness** | [rbi.org.in – Consumer Advisory](https://www.rbi.org.in/scripts/FS_PressRelease.aspx?prid=53185) |

---

## Dependencies

| Package | Version | Purpose |
|---|---|---|
| `streamlit` | ≥ 1.41.0 | Web UI framework |
| `google-genai` | ≥ 1.0.0 | Official Gemini API SDK |
| `pydantic` | ≥ 2.10.0 | Structured output validation |
| `python-dotenv` | ≥ 1.0.1 | `.env` loading |
| `pillow` | ≥ 10.0.0 | Image validation for screenshots |

No additional runtime dependencies. Total committed source size: ~240 KB.
