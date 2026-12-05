# ScamCheck

**ScamCheck** is a web-based phishing and digital-scam detection system built for the Ethical Hacking course final project. It statically analyses URLs, emails, and chat/SMS messages with auditable rule-based detection, explains every indicator it finds, computes a 0–100 risk score, and keeps a local scan history with per-scan PDF reports generated from the actual results.

> ScamCheck performs **static, local analysis only**. It never opens a submitted URL, never resolves DNS, never downloads attachments, and never sends content to an external service. A score is an indication to investigate further — never a guarantee that content is safe or malicious.

## 1. Project Overview

### Background

Phishing pages, fake banking/e-wallet messages, prize scams, fake delivery notices, and fraudulent job offers reach users through links in messages and email. Victims often have only seconds to judge whether a link or message is trustworthy, and the most dangerous ones deliberately mimic official brands, create urgency, and ask for one-time passwords (OTP), PINs, or transfers.

### Purpose

ScamCheck helps a user make that first judgement more safely:

- paste a suspicious URL, email, or message;
- receive an explainable risk assessment (score, Low/Medium/High level, indicators with evidence, and recommendations);
- verify the result through official channels before acting.

### Scope and limitations (summary)

- In scope: static analysis of URL structure/domain, email headers and body text, and message text/context, including Indonesian-language scam patterns; local scan history; per-scan PDF reports.
- Out of scope: visiting pages, checking live domain reputation, TLS certificates, WHOIS/age, page content or JavaScript behaviour, and executing/opening attachments.
- Full detection rules, weights, and scoring are documented in [`docs/detection-rules.md`](docs/detection-rules.md). Limitations are listed in §12 below.

## 2. Team Information

> TODO (team): replace the placeholders below with the real names and student IDs (NIM). Do not submit placeholders.

| # | Name | Student ID (NIM) | Role |
|---|---|---|---|
| 1 | `[TODO: Member 1 full name]` | `[TODO: NIM]` | `[TODO: e.g. Backend & detection engine]` |
| 2 | `[TODO: Member 2 full name]` | `[TODO: NIM]` | `[TODO: e.g. Frontend / UI]` |
| 3 | `[TODO: Member 3 full name]` | `[TODO: NIM]` | `[TODO: e.g. Testing & documentation]` |
| 4 | `[TODO: Member 4 full name]` | `[TODO: NIM]` | `[TODO: e.g. …]` |

Course: Ethical Hacking — final project. Repository (private): `https://github.com/365zakia/scamcheck.git`, working branch `amel`.

## 3. Features

### 3.1 URL Scanner

- **Input:** a single `http://` or `https://` URL (a bare domain is normalised and reported as an indicator), max 2048 characters.
- **Process:** local parsing/validation, then nine independent static checks — URL syntax, IP-literal hostname, suspicious characters, suspicious keywords, excessive subdomains, URL length, misleading structure, domain similarity (typosquatting, RapidFuzz), and brand impersonation — combined with per-group score caps (syntax 6 + network 24 + lexical 16 + structure 24 + domain 30 = 100).
- **Output:** Risk Score 0–100, Low (0–29) / Medium (30–59) / High (60–100), every indicator with evidence and explanation, per-group score breakdown, recommendations, and limitations.
- **Benefit:** quickly tells a user *why* a link looks risky (e.g. `paypal.com.evil.com`, an IP-literal host, or a typosquat) without ever visiting it.

### 3.2 Email Scanner

- **Input:** sender (address or `Name <address>`), subject, and body/header text — all treated as untrusted plain text.
- **Process:** header/sender validation, authentication-claim checks (SPF/DKIM/DMARC text), lookalike sender domains, link-text vs. link-target mismatch, risky attachment names, credential-request and social-engineering patterns, Indonesian scam scenarios, and static analysis of embedded URLs (never opened).
- **Output:** score and Low/Medium/High level from the multi-channel scoring (Low 0–19, Medium 20–59, High 60–100), findings with evidence, recommendations.
- **Benefit:** flags emails that impersonate a bank/service, pressure the recipient, or hide a malicious destination behind friendly link text.

### 3.3 Message Scanner

- **Input:** message text, with optional platform (SMS/WhatsApp/Telegram/…) and sender context.
- **Process:** account/phone-number patterns, direct-contact links, link-plus-call-to-action patterns, credential/payment/urgency/authority patterns, Indonesian scam scenarios (banking, e-wallet, delivery, jobs, prizes, investment, loans, romance), and static analysis of embedded URLs.
- **Output:** same explainable score/findings/recommendations contract as the Email Scanner.
- **Benefit:** helps a user recognise prize, delivery, account-block, and OTP-collection scams written in Indonesian before replying, clicking, or transferring money.

### Supporting features

- **Scan History (SQLite):** every valid, assessed scan is stored locally with sensitive values redacted. URL scans save by default (the form checkbox can opt out); **email and message scans are saved only with explicit consent**. History supports search, type/risk filters, and pagination; each record can be reopened in detail.
- **Dashboard:** statistics (totals, risk distribution, per-type counts, 7-day activity, recent scans) computed from the stored scans — no sample data.
- **Reports page:** the same actual statistics plus a recent-scans table; PDF export is per scan (below).
- **PDF report per scan:** `GET /history/<scan_id>/report.pdf`, generated from the stored record itself — id, scan type, time, score, level, scanned content, findings, and recommendations match the result page. No placeholder/sample content.
- **JSON API:** `POST /api/scan` for `url`, `email`, and `message` (see §7). API scans are never persisted.
- **Scam Intelligence:** static educational reference content about common scam categories with prevention steps and official sources. It is *not* detection output.
- **Settings page:** local display preferences stored in the browser (`localStorage`); no server-side settings are changed.

## 4. System Architecture

ScamCheck is a server-rendered Flask application (no SPA/build step). One analysis object is the single source of truth for a scan: the object rendered to the user is the same object persisted to history, counted by the dashboard, shown on the history detail page, returned by the API, and printed to PDF.

```mermaid
flowchart LR
    User[User / Browser<br/>Jinja templates + static CSS/JS] -->|GET /scanner, POST /scan form + CSRF token| Routes[Flask routes<br/>app/routes/main.py]
    APIClient[API client] -->|POST /api/scan JSON| Routes
    Routes -->|url: one canonical result| ScanSvc[app/services/scan_service.py<br/>analyze_url_input]
    Routes -->|email / message| Multi[app/detection/engine.py<br/>analyze - multi-channel]
    ScanSvc --> UrlEngine[Static URL engine<br/>analyze_url + checks/ + scoring.py]
    Multi --> EmailMsg[email_analysis / message_analysis<br/>keywords / social_engineering<br/>indonesian_patterns / embedded_urls]
    UrlEngine --> Result{Single result object<br/>score, level, findings,<br/>recommendations}
    EmailMsg --> Result
    Routes -->|save_scan, after redaction| Repo[app/database/repository.py<br/>SQLite instance/scamcheck.db]
    Repo -->|get_scan / list_scans / get_dashboard_stats| Routes
    Routes -->|generate_scan_report_pdf| PDF[PDF report<br/>app/services/report_service.py]
    Routes --> Dash[Dashboard / History / Reports pages]
    Sec[app/security.py + Flask-WTF CSRF<br/>headers, rate limit, size limit] -.wrap.-> Routes
```

Main modules:

| Module | Responsibility |
|---|---|
| `run.py`, `config.py` | Entry point and configuration classes (development/production/testing), `.env` loading via python-dotenv |
| `app/__init__.py` | Application factory `create_app()`: refuses to start in production without a real `SECRET_KEY` |
| `app/security.py` | Security headers (CSP, `nosniff`, frame denial, referrer policy, HTTPS-only HSTS), in-process rate limiting for scan endpoints, 413 handling |
| `app/routes/main.py` | Pages and endpoints: dashboard, scanner, `POST /scan`, `POST /api/scan`, history + detail, reports, per-scan PDF, intelligence, settings |
| `app/services/scan_service.py` | Converts the URL engine output into the stable result contract for HTML/API/history; also builds the “unknown scan type” result |
| `app/services/report_service.py` | Generates the per-scan PDF from an actual result record (ReportLab) |
| `app/services/sample_data.py` | Educational Scam Intelligence reference content only (no scan data) |
| `app/detection/` | Rule-based engines: `engine.py` (`analyze`, `analyze_url`), `url_parser.py`, `checks/*` (nine URL rules), `brands.py`, `email_analysis.py`, `message_analysis.py`, `embedded_urls.py`, `suspicious_keywords.py`, `social_engineering.py`, `indonesian_patterns.py`, `scoring.py` (URL group caps), `risk_scoring.py` (multi-channel), `validators.py` |
| `app/database/` | SQLite persistence: `repository.py` (`save_scan`, `get_scan`, `list_scans`, `get_dashboard_stats`, parameterised queries only) and `sanitizer.py` (redaction before storage) |
| `app/templates/`, `app/static/` | Server-rendered HTML (Jinja, auto-escaped) and CSS/JavaScript |

## 5. Detection Workflow

```mermaid
flowchart TD
    A[Scanner form or JSON API<br/>url / email / message] --> B{Valid scan_type?}
    B -->|no| B1[400: unknown scan type<br/>nothing is analysed]
    B -->|yes| C[Validate input<br/>length caps, control chars,<br/>URL scheme/host rules]
    C -->|invalid| D[400 invalid result<br/>no score, not stored]
    C -->|valid| E{Channel}
    E -->|URL| F[Parse + normalise URL<br/>9 static checks]
    E -->|Email| G[Compose sender/subject/body<br/>header, sender-domain,<br/>link and pattern checks]
    E -->|Message| H[Sender/platform context<br/>pattern and scenario checks]
    G --> I[Extract embedded URLs<br/>static analysis only]
    H --> I
    F --> J[Score: URL group caps<br/>or multi-channel category max]
    I --> J
    J --> K[Risk Score 0-100<br/>Low / Medium / High<br/>findings + recommendations]
    K --> L[Render result page / JSON]
    L --> M{Save allowed?}
    M -->|URL: default yes, opt-out possible<br/>Email/Message: explicit consent only| N[Redact sensitive values<br/>store in SQLite]
    M -->|no| O[Result shown only,<br/>nothing stored]
    N --> P[History, dashboard stats,<br/>detail page, PDF report]
```

Channel differences that matter: URL scans use the static URL engine and its thresholds (Low 0–29, Medium 30–59, High 60–100); email/message scans use the multi-channel engine (Low 0–19, Medium 20–59, High 60–100). **Scores from different channels use different scales and must not be compared directly.** Within the URL channel, the *same* result object feeds the result page, history, detail, dashboard, API, and PDF — history never re-runs a different engine.

## 6. Technology Stack

Only technologies actually used by the project (see `requirements.txt`):

- **Python 3.12** — application and detection code
- **Flask 3.x** — web framework, routing, Jinja templates, sessions (CSRF tokens)
- **Flask-WTF** — CSRF protection for the scanner form
- **python-dotenv** — loads `.env` configuration
- **SQLite** (via Python's standard `sqlite3`, local `instance/scamcheck.db`) — scan-history persistence. Note: the `SQLALCHEMY_DATABASE_URI` config key is a legacy name; no SQLAlchemy is used.
- **HTML / CSS / JavaScript** — server-rendered pages, no frontend build step
- **tldextract** — public-suffix parsing from the bundled local snapshot only (no network)
- **RapidFuzz** — domain-similarity (typosquatting) string comparison
- **ReportLab** — per-scan PDF generation
- **pytest** — test suite (`requirements-dev.txt`), including a fixture that fails any test attempting network access

There is **no AI/LLM runtime, no database server, and no external API** in the delivered application (see §11).

## 7. Installation and Setup

Prerequisites: Python 3.12 (3.10+ should also work) and `pip`.

```bash
# 1. Clone (private repository — use your GitHub access)
git clone https://github.com/365zakia/scamcheck.git
cd scamcheck
git checkout amel

# 2. Virtual environment
python -m venv venv

# Windows (PowerShell)
venv\Scripts\activate
# Linux/macOS
source venv/bin/activate

# 3. Dependencies
pip install -r requirements.txt          # application
pip install -r requirements-dev.txt       # + pytest, for tests only

# 4. Environment (example values only — never commit a real .env)
cp .env.example .env                     # Windows: copy .env.example .env

# 5. Run (development: debug on, development-only secret fallback)
python run.py
# Open http://127.0.0.1:5000
```

Configuration (`config.py`, `.env` loaded with python-dotenv):

- `FLASK_ENV=development` (default) uses `DevelopmentConfig`: `DEBUG=True`. Use this only locally.
- `FLASK_ENV=production` uses `ProductionConfig`: debug off and a **real `SECRET_KEY` is required** — the app refuses to start without one. Generate one with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
- `FLASK_DEBUG` never enables the debugger under the production config.
- `DATABASE_URL` defaults to local SQLite at `instance/scamcheck.db` (created automatically; git-ignored).
- `MAX_CONTENT_LENGTH` is 64 KiB; scan endpoints are rate-limited to 30 requests/minute/IP (in-process, see §10).

Run the tests:

```bash
python -m pytest -q
```

### JSON API

```http
POST /api/scan
Content-Type: application/json

{"scan_type": "url", "url_input": "https://example.com/login"}
{"scan_type": "email", "email_sender": "Bank BCA <cs@bca-secure.example>",
 "email_subject": "Verifikasi akun", "email_input": "Kirim OTP Anda melalui tautan ini."}
{"scan_type": "message", "message_input": "Anda menang undian. Kirim OTP lalu transfer biaya admin.",
 "message_sender": "Hadiah Resmi", "message_platform": "WhatsApp"}
```

Responses include `analysis_status` (`completed`/`invalid`/`unavailable`/`error`), `engine`, `risk_score`, `risk_level`, findings/indicators, explanation, and recommendations. HTTP 200 = completed, 400 = invalid input or unknown scan type, 413 = oversized request, 429 = rate limited, 500 = internal error (no score fabricated). API scans are **not** saved to history. The API is stateless (no cookies/auth), so it is exempt from CSRF tokens by design; the browser form is not.

## 8. Screenshots

> TODO (team): capture real screenshots of the running app and save them at the paths below, then remove this note. Do not fabricate screenshots. Suggested capture: run `python run.py`, use a clean local database, and exercise each screen once.

| Screen | File | Status |
|---|---|---|
| Dashboard | `docs/screenshots/dashboard.png` | TODO: capture |
| URL Scanner | `docs/screenshots/url-scanner.png` | TODO: capture |
| Email Scanner | `docs/screenshots/email-scanner.png` | TODO: capture |
| Message Scanner | `docs/screenshots/message-scanner.png` | TODO: capture |
| Analysis result | `docs/screenshots/analysis-result.png` | TODO: capture |
| Scan history | `docs/screenshots/history.png` | TODO: capture |
| PDF report | `docs/screenshots/pdf-report.png` | TODO: capture (screenshot of the opened PDF) |

## 9. Testing

Run with `python -m pytest -q` (install `requirements-dev.txt` first). Current result: **178 passed, 0 failed** (123 pre-existing tests plus the consistency/security/scenario regression tests added with this revision; no tests were deleted — CSRF is enabled in tests, and the test client obtains a real token from the scanner page like a browser).

The table below records representative scenarios with their **actual** outcomes from the current test suite (`tests/test_scanner_scenarios.py`, `tests/test_regression_consistency_security.py`, and the pre-existing suites). Scores are engine outputs, not expectations invented for this table.

| No. | Test Scenario | Input | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| 1 | URL Scanner — normal URL | `https://www.example.com/` | Completed, Low | 200, score 0, Low | PASS |
| 2 | URL Scanner — official Google APIs domain (former false positive) | `https://www.googleapis.com/` | No brand-impersonation finding | 200, score 0, no brand/domain finding | PASS |
| 3 | URL Scanner — official AWS domain (former false positive) | `https://s3.amazonaws.com/` | No brand-impersonation finding | 200, score 0, no brand/domain finding | PASS |
| 4 | URL Scanner — official Microsoft Online domain (former false positive) | `https://login.microsoftonline.com/` | No brand-impersonation finding | 200, score 3, Low (keyword only) | PASS |
| 5 | URL Scanner — suspicious IP host | `http://192.168.10.5/login/verify` | Medium | 200, score 34, Medium | PASS |
| 6 | URL Scanner — brand-impersonation chain | `http://paypal.com.a.b.c.evil.xyz/login/verify/account/update/bonus?otp=transfer` | High; same result in history | 200, score 66, High in result page, API, history, and PDF | PASS |
| 7 | URL Scanner — lookalike subdomain of a real brand | `https://paypal.com.evil.com/login` | Brand impersonation detected | Finding `brand_impersonation` present | PASS |
| 8 | URL Scanner — typosquat | `https://paypa1.com/` | Domain similarity detected | Finding `domain_similarity` present | PASS |
| 9 | URL Scanner — invalid input | `not a url`, `javascript:alert(1)`, `` (empty) | 400 invalid, no score | 400, `analysis_status=invalid`, `risk_score=null` | PASS |
| 10 | Unknown scan type | `scan_type=bogus` (form and API) | 400, not silently analysed as URL | 400 `unavailable`/"tidak dikenal" | PASS |
| 11 | Email Scanner — normal email | Sender `cs@example.com`, “Halo, rapat kita besok…” | Low | Score 0, Low | PASS |
| 12 | Email Scanner — OTP request, lookalike sender | `cs@bca-secure.example`, “Kirim OTP Anda melalui tautan ini.” | Medium or higher | Score 45, Medium | PASS |
| 13 | Email Scanner — suspicious embedded URL | Body links to `paypal.com.evil.com/login` and asks for OTP | Medium or higher | Score 51, Medium | PASS |
| 14 | Message Scanner — normal message | “Halo, rapat kita besok jam 10…” | Low | Score 0, Low | PASS |
| 15 | Message Scanner — Indonesian prize/OTP scam | “Selamat! Anda menang undian. Klik http://bit.ly/abc dan kirim OTP…” | High | Score 64, High | PASS |
| 16 | Message Scanner — urgency + transfer pressure | “Akun Anda akan diblokir dalam 30 menit. Segera transfer…” | Medium | Score 45, Medium | PASS |
| 17 | Consent — email/message without opt-in | POST email/message, no `save_history` | Nothing stored | History total unchanged | PASS |
| 18 | Redaction before storage | OTP/password/token/account/phone in scanned text | Secrets masked in stored record | Stored content contains `[DISENSOR]`/`****####`, never the raw values | PASS |
| 19 | CSRF — form POST without token | `POST /scan` (raw client) | Rejected | 400 | PASS |
| 20 | Security headers | `GET /scanner`, `POST /api/scan` | `nosniff`, frame denial, CSP, referrer policy | All present; HSTS only over HTTPS | PASS |
| 21 | Rate limiting | >30 scan requests/minute/IP (test lowers budget to 3) | 429 after budget | 4th request → 429 | PASS |
| 22 | Oversized request | Message of 70,000 chars (>64 KiB cap) | 413 | 413 | PASS |
| 23 | PDF from actual scan | Download PDF of scenario 6 | PDF contains id, `66/100`, High, findings | `%PDF` with the actual id, score, level, and indicators extracted from the PDF stream | PASS |
| 24 | Internal engine failure | Engine raises (monkeypatched in test) | 500, no score, no traceback/secret | 500 `error`, clean message | PASS |

## 10. Security and Privacy

**What is processed.** Only the text the user submits to the scanner (URL, email fields, message text plus optional sender/platform). Analysis is static and local: ScamCheck never opens the URL, performs DNS lookups, downloads attachments, executes content, or calls external reputation services. `tldextract` uses its bundled suffix snapshot only.

**What is stored.** Valid, assessed scans are stored in local SQLite (`instance/scamcheck.db`, git-ignored): id, type, (redacted) content, score, level, engine/version, explanation, recommendations, category scores, findings, and timestamp. URL scans save by default unless the user unchecks “Simpan hasil ke Scan History”; **email and message scans are saved only when the user explicitly consents**. Invalid/unassessable input is not stored as a fake “Low” record. API scans are never stored.

**Redaction.** Before storage, `app/database/sanitizer.py` masks URL credentials, bearer/secret values, OTP/PIN/verification codes, email local-parts, phone numbers, and long account numbers. Application logs never record email/message content; save-failure logging records only the technical error.

**Web security.**

- CSRF: Flask-WTF tokens protect the HTML scanner form (enabled in all configurations, including tests). The stateless JSON API is exempt by design (no cookies/auth to ride).
- Headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, a restrictive `Content-Security-Policy` (`default-src 'self'`, fonts/styles for Google Fonts, `frame-ancestors 'none'`), `Referrer-Policy: strict-origin-when-cross-origin`, and HSTS **only** on HTTPS requests.
- Request size: Flask `MAX_CONTENT_LENGTH` = 64 KiB (413 beyond that), plus per-field length caps (URL 2048; email/message 5000).
- Rate limiting: 30 scan requests/minute per IP per endpoint, enforced in-process. This suits a local single-process demo; a multi-process deployment would need a shared store. (Items 19–22 in §9 test these controls.)
- Secrets: production mode refuses to start without a real `SECRET_KEY` from the environment; debug is off outside the explicit development config. `.env`, the local DB, and virtual environments are git-ignored.
- Queries are parameterised and all output is Jinja-escaped.

**Limits.** ScamCheck is a local, single-user demo application: there are no accounts, so per-scan PDFs/history have no per-user ownership checks. If it becomes multi-user, authorisation must be added before history/PDF access. Do not enter real passwords, OTPs, PINs, or credentials into the scanner.

## 11. AI Implementation

ScamCheck does **not** use AI/LLM technology at runtime. All detection decisions and scores come from deterministic, auditable rules (regular expressions, keyword/context patterns, and RapidFuzz string similarity for typosquatting — a classical fuzzy-matching algorithm, not a trained model). There are no model API keys, no network model calls, and no ML inference in the delivered application; `.env.example` therefore contains no AI provider settings.

AI coding assistants may have helped the team *write* code and documentation during development. That is different from AI being a component of the application: removing those tools does not change how ScamCheck behaves, and every score can be traced to a named rule, weight, and evidence string in `docs/detection-rules.md`.

## 12. Limitations

- **False positives / false negatives are possible.** Heuristics (keywords, TLDs, subdomains, lookalike domains) also occur on legitimate services — e.g. official domains that contain a brand token needed verified allow-listing (`googleapis.com`, `amazonaws.com`, `microsoftonline.com`) — and novel scams that avoid known patterns will be missed.
- **No live reputation checks:** no domain-reputation/WHOIS/age lookup, no TLS-certificate inspection.
- **No content fetching:** the page behind a URL, scripts, redirects, and email attachments are never opened or executed, so a benign-looking URL can still lead to a malicious page (and vice versa).
- **Small brand dataset:** only brands listed in `app/detection/brands.py` can trigger impersonation/similarity rules; internationalised-domain homographs are only partially covered.
- **Scores are indicative, per channel.** URL and email/message scores use different thresholds and are not comparable; a Low result is not a guarantee of safety.
- **Local-demo constraints:** in-process rate limiting and a local SQLite file; not designed for concurrent multi-user hosting.

## 13. Ethical Considerations

- Use ScamCheck only to assess content you have received or are authorised to test. Do not scan third parties’ systems actively — the tool is passive and static by design, and must not be repurposed to probe, fetch, or attack targets.
- Protect privacy: do not paste real credentials, OTPs, PINs, private messages, or other people’s personal data into the scanner. Prefer synthetic or redacted examples for demonstrations.
- Treat every result as a starting point for verification through official channels (official apps, typed addresses, published phone numbers) — never act on a message solely because a tool scored it Low, and never accuse a sender solely because it scored High.
- Report suspected fraud to the relevant institution/platform and Indonesia’s Anti-Scam Centre (IASC) where appropriate; the Scam Intelligence page links official sources.

## 14. Demo Video

> TODO (team): record a 3–5 minute demonstration walkthrough (guide: [`docs/DEMO_GUIDE.md`](docs/DEMO_GUIDE.md)), upload it as **unlisted/private** YouTube video as required by the course, and paste the link here. Do not invent a URL.

- Video (YouTube, 3–5 minutes): `[TODO: insert YouTube URL]`

---

For detection rules, weights, and scoring details see [`docs/detection-rules.md`](docs/detection-rules.md). For the presentation flow and timing see [`docs/DEMO_GUIDE.md`](docs/DEMO_GUIDE.md).
