git commit -m "test(reports): add PDF report button test and update regression tests""""Regression tests: URL consistency, brand false positives, Flask security.

These tests cover the audit findings fixed in Tahap 1/Tahap 3:

* one URL analysis object feeds the result page, history, dashboard
  statistics, detail page, JSON API and PDF (no second-engine re-analysis),
* official service domains are not flagged as brand impersonation while
  lookalike domains still are,
* CSRF protection, security headers, request-size limit and rate limiting,
* actual-scan PDF content (extracted from the generated PDF stream).
"""

from __future__ import annotations

import base64
import re
import zlib

import pytest
from flask.testing import FlaskClient

from app import create_app
from app.database import get_scan, list_scans, save_scan
from app.database.sanitizer import redact_sensitive
from app.detection import analyze, analyze_url
from app.services.scan_service import analyze_url_input

HIGH_RISK_URL = (
    "http://paypal.com.a.b.c.evil.xyz/login/verify/account/update/bonus?otp=transfer"
)


def _pdf_text(pdf: bytes) -> str:
    """Extract visible text from a ReportLab PDF without extra dependencies.

    Streams are located using each object's declared ``/Length`` rather
    than scanning for ``endstream`` in the compressed bytes, so an
    incidental delimiter sequence in a stream cannot truncate a page.
    """

    chunks: list[str] = []
    for match in re.finditer(rb"/Length\s+(\d+)\s*>>\s*stream\r?\n", pdf):
        start = match.end()
        chunk = pdf[start : start + int(match.group(1))]
        chunk = b"".join(chunk.split()).rstrip(b"~>")
        try:
            decoded = zlib.decompress(base64.a85decode(chunk, adobe=False))
        except Exception:
            continue
        text = decoded.decode("latin-1", errors="ignore")
        for value in re.findall(r"\(((?:\\.|[^()\\])*)\)\s*Tj", text):
            value = re.sub(r"\\([()\\])", r"\1", value)
            chunks.append(value)
    return " ".join(chunks)


def _keys(result) -> set[str]:
    return {item["key"] for item in result["scored"]["indicators"]}


# ---------------------------------------------------------------------------
# 1.1 / 2.1(1-2): one analysis object everywhere
# ---------------------------------------------------------------------------


def test_url_scan_result_history_and_api_are_consistent(client, app):
    api = client.post("/api/scan", json={"scan_type": "url", "url_input": HIGH_RISK_URL})
    assert api.status_code == 200
    api_data = api.get_json()

    page = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": HIGH_RISK_URL, "save_history": "1"},
    )
    assert page.status_code == 200

    with app.app_context():
        history = list_scans(scan_type="url", risk_level="High")
        assert history["total"] == 1
        item = history["items"][0]
        stored = get_scan(item["id"])

    # The previously reported 66/High (rendered) vs 57/Medium (stored) split
    # must be impossible now: history stores the rendered object itself.
    canonical = analyze_url_input(HIGH_RISK_URL)
    assert api_data["risk_score"] == canonical["risk_score"] == 66
    assert api_data["risk_level"] == canonical["risk_level"] == "High"
    assert item["score"] == 66
    assert item["risk_level"] == "High"
    assert stored["risk_score"] == 66
    assert stored["risk_level"] == "High"
    assert stored["risk_label"] == "Tinggi"
    assert stored["finding_count"] == canonical["indicator_count"] == len(
        stored["findings"]
    )
    assert {f["indicator"] for f in stored["findings"]} == {
        i["name"] for i in canonical["indicators"]
    }
    assert stored["recommendations"] == canonical["recommendations"]
    assert stored["explanation"] == canonical["explanation"]
    assert stored["generated_at"] == canonical["generated_at"] or stored[
        "generated_at"
    ][:16] == canonical["generated_at"][:16]
    # The rendered result page (this scan's own id) links to its PDF.
    assert b"Download PDF" in page.data


def test_url_history_detail_page_shows_same_score_and_findings(client, app):
    client.post(
        "/scan",
        data={"scan_type": "url", "url_input": HIGH_RISK_URL, "save_history": "1"},
    )
    with app.app_context():
        scan_id = list_scans()["items"][0]["id"]

    detail = client.get(f"/history/{scan_id}")
    assert detail.status_code == 200
    assert b"66" in detail.data
    assert b"Peniruan nama merek" in detail.data
    assert b"RIWAYAT TERSIMPAN" in detail.data
    assert b"Download PDF" in detail.data


def test_save_scan_accepts_canonical_url_result_directly(app):
    result = analyze_url_input("https://example.com/news")
    with app.app_context():
        scan_id = save_scan(result)
        assert scan_id == result["id"]
        stored = get_scan(scan_id)
    assert stored["risk_score"] == result["risk_score"]
    assert stored["risk_level"] == result["risk_level"]


def test_dashboard_counts_use_the_stored_url_result(client, app):
    client.post(
        "/scan",
        data={"scan_type": "url", "url_input": HIGH_RISK_URL, "save_history": "1"},
    )
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert b"DATA SAMPEL" not in dashboard.data


# ---------------------------------------------------------------------------
# 1.2 / 2.1(3-4): official domains vs lookalikes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://www.googleapis.com/",
        "https://s3.amazonaws.com/",
        "https://login.microsoftonline.com/",
        "https://www.google.com/",
        "https://amazon.com/",
        "https://login.microsoft.com/",
    ],
)
def test_official_service_domains_are_not_brand_flagged(url):
    result = analyze_url(url)
    assert "brand_impersonation" not in _keys(result)
    assert "domain_similarity" not in _keys(result)

    service = analyze_url_input(url)
    assert not any(
        item["key"] in {"brand_impersonation", "domain_similarity"}
        for item in service["indicators"]
    )

    multi = analyze("url", url)
    assert not any(
        "brand_impersonation" in f["code"] for f in multi["findings"]
    )


@pytest.mark.parametrize(
    ("url", "expected_key"),
    [
        ("https://paypal.com.evil.com/login", "brand_impersonation"),
        ("https://googleapis.com.evil.com/", "brand_impersonation"),
        ("https://microsoftonline.com.evil.com/", "brand_impersonation"),
        ("https://www.google.com.evil.com/", "brand_impersonation"),
        ("https://fake-paypal-login.example.com/", "brand_impersonation"),
        ("https://paypa1.com/", "domain_similarity"),
        ("https://gooogle.com/", "domain_similarity"),
    ],
)
def test_lookalike_domains_are_still_flagged(url, expected_key):
    assert expected_key in _keys(analyze_url(url))


# ---------------------------------------------------------------------------
# 1.3 / 2.1(8-10): CSRF, headers, rate limiting, request size
# ---------------------------------------------------------------------------


def test_csrf_token_required_for_scan_form(raw_client, app):
    rejected = raw_client.post(
        "/scan", data={"scan_type": "url", "url_input": "https://example.com/"}
    )
    assert rejected.status_code == 400

    from conftest import fetch_csrf_token

    token = fetch_csrf_token(raw_client)
    accepted = raw_client.post(
        "/scan",
        data={
            "scan_type": "url",
            "url_input": "https://example.com/",
            "csrf_token": token,
            "save_history": "0",
        },
    )
    assert accepted.status_code == 200

    wrong = raw_client.post(
        "/scan",
        data={
            "scan_type": "url",
            "url_input": "https://example.com/",
            "csrf_token": "definitely-wrong",
        },
    )
    assert wrong.status_code == 400


def test_api_scan_is_stateless_without_csrf_token(client):
    # The JSON API sets no auth cookie; it is exempt by design (documented).
    response = FlaskClient(client.application).post(
        "/api/scan", json={"scan_type": "url", "url_input": "https://example.com/"}
    )
    assert response.status_code == 200


def test_security_headers_present_on_http(client):
    response = client.get("/scanner")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "form-action 'self'" in csp
    # HSTS is only advertised over HTTPS.
    assert "Strict-Transport-Security" not in response.headers


def test_security_headers_on_api_responses_too(client):
    response = client.post(
        "/api/scan", json={"scan_type": "url", "url_input": "https://example.com/"}
    )
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_rate_limiting_returns_429_after_budget():
    application = create_app("config.TestingConfig")
    application.config.update(
        TESTING=True,
        SECRET_KEY="test-secret",
        RATE_LIMIT_MAX_REQUESTS=3,
        RATE_LIMIT_WINDOW_SECONDS=60,
    )
    raw = FlaskClient(application)
    statuses = [
        raw.post(
            "/api/scan",
            json={"scan_type": "url", "url_input": "https://example.com/"},
        ).status_code
        for _ in range(4)
    ]
    assert statuses[:3] == [200, 200, 200]
    assert statuses[3] == 429


def test_oversized_request_is_rejected_with_413(client):
    response = client.post(
        "/api/scan",
        json={"scan_type": "message", "message_input": "a" * 70000},
    )
    assert response.status_code == 413


# ---------------------------------------------------------------------------
# 2.1(5-7,11-12,14): validation, redaction, consent, error handling
# ---------------------------------------------------------------------------


def test_unknown_scan_type_is_rejected_html_and_api(client):
    html = client.post(
        "/scan", data={"scan_type": "bogus", "url_input": "https://example.com/"}
    )
    assert html.status_code == 400
    assert b"tidak dikenal" in html.data.lower()

    api = client.post("/api/scan", json={"scan_type": "bogus", "url_input": "x"})
    assert api.status_code == 400
    assert api.get_json()["analysis_status"] == "unavailable"


@pytest.mark.parametrize(
    "url", ["", "not a url", "javascript:alert(1)", "ftp://example.com/x", "http://"]
)
def test_invalid_url_inputs_are_rejected_safely(client, url):
    response = client.post("/api/scan", json={"scan_type": "url", "url_input": url})
    assert response.status_code == 400
    data = response.get_json()
    assert data["analysis_status"] == "invalid"
    assert data["risk_score"] is None


def test_too_long_url_is_rejected():
    response_data = analyze_url_input("https://example.com/" + "a" * 2100)
    assert response_data["analysis_status"] == "invalid"
    assert response_data["error_code"] == "too_long"


def test_control_characters_in_url_input_are_rejected(client):
    response = client.post(
        "/api/scan",
        json={"scan_type": "url", "url_input": "https://example.com/\x00"},
    )
    assert response.status_code == 400
    assert response.get_json()["error_code"] == "control_character"


def test_redaction_masks_secrets_account_and_phone():
    redacted = redact_sensitive(
        "OTP 123456 password: rahasia123 token: abcdef1234567890 "
        "rekening 1234567890123 hubungi 081234567890 budi@example.com"
    )
    assert "123456" not in redacted
    assert "rahasia123" not in redacted
    assert "abcdef1234567890" not in redacted
    assert "1234567890123" not in redacted
    assert "081234567890" not in redacted
    assert "budi@example.com" not in redacted
    assert "[DISENSOR]" in redacted


def test_email_and_message_saving_requires_consent(client, app):
    client.post(
        "/scan",
        data={"scan_type": "message", "message_input": "Halo, rapat besok."},
    )
    client.post(
        "/scan",
        data={"scan_type": "email", "email_input": "Halo, rapat besok."},
    )
    with app.app_context():
        assert list_scans()["total"] == 0

    client.post(
        "/scan",
        data={
            "scan_type": "message",
            "message_input": "Halo, rapat besok.",
            "save_history": "1",
        },
    )
    with app.app_context():
        assert list_scans()["total"] == 1


def test_api_internal_error_is_reported_without_traceback(client, monkeypatch):
    def fail(_raw):
        raise RuntimeError("simulated failure with secret detail")

    monkeypatch.setattr("app.services.scan_service.analyze_url", fail)
    response = client.post(
        "/api/scan", json={"scan_type": "url", "url_input": "https://example.com/"}
    )
    assert response.status_code == 500
    data = response.get_json()
    assert data["analysis_status"] == "error"
    assert data["risk_score"] is None
    assert b"Traceback" not in response.data
    assert b"simulated failure" not in response.data


# ---------------------------------------------------------------------------
# 3.1 / 2.1(13): PDF from the actual scan
# ---------------------------------------------------------------------------


def test_pdf_report_matches_actual_scan(client, app):
    client.post(
        "/scan",
        data={"scan_type": "url", "url_input": HIGH_RISK_URL, "save_history": "1"},
    )
    with app.app_context():
        stored = get_scan(list_scans()["items"][0]["id"])

    response = client.get(f"/history/{stored['id']}/report.pdf")
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.data.startswith(b"%PDF")

    text = _pdf_text(response.data)
    assert stored["id"] in text
    assert "66/100" in text
    assert "High" in text
    assert "paypal.com.a.b.c.evil.xyz" in text
    assert "Peniruan nama merek" in text
    # Recommendations from the actual analysis must be present.
    assert stored["recommendations"]
    assert stored["recommendations"][0].split()[0].strip(".,") in text


def test_pdf_for_unknown_scan_returns_404(client):
    assert client.get("/history/SC-TIDAK-ADA/report.pdf").status_code == 404


def test_pdf_generation_tolerates_missing_optional_fields():
    from app.services.report_service import generate_scan_report_pdf

    pdf = generate_scan_report_pdf({"id": "SC-MIN-1", "risk_score": 0, "risk_level": "Low"})
    assert pdf.startswith(b"%PDF")
    assert "SC-MIN-1" in _pdf_text(pdf)
