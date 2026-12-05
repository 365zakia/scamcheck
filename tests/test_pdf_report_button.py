"""Regression tests for the "Download PDF" button visibility.

Covered behaviour (the bug: the button did not appear at all):

* a scan that is actually stored (``save_scan()`` returns an id) shows a
  "Download PDF" button -- label + download icon -- linking to
  ``/history/<that scan_id>/report.pdf``, on the result page for URL,
  Email and Message scanners alike;
* a scan that is not stored (email/message without consent, URL opt-out,
  invalid input, or ``save_scan()`` returning ``None``) shows no button,
  so no link can point at a non-existent scan;
* the history detail page, the History list and the Reports page show
  the same button for every stored scan;
* clicking through downloads a valid PDF whose contents match the
  stored record, and an unknown id returns 404.
"""

from __future__ import annotations

import base64
import re
import zlib

import pytest

from app.database import get_scan, list_scans

HIGH_RISK_URL = (
    "http://paypal.com.a.b.c.evil.xyz/login/verify/account/update/bonus?otp=transfer"
)
PHISHING_EMAIL = {
    "email_sender": "cs@bca.co.id",
    "email_subject": "Verifikasi akun Anda",
    "email_input": "Klik https://paypal.com.evil.com/login dan kirim OTP sekarang juga.",
}
PHISHING_MESSAGE = (
    "Selamat! Anda menang undian. Klik http://bit.ly/abc dan kirim OTP untuk "
    "klaim hadiah."
)

_DOWNLOAD_ICON = b'<path d="M12 3v11M7 10l5 5 5-5"/>'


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
            chunks.append(re.sub(r"\\([()\\])", r"\1", value))
    return " ".join(chunks)


def _report_hrefs(html: bytes) -> list[str]:
    return [
        href.decode()
        for href in re.findall(rb'href="([^"]*/report\.pdf)"', html)
    ]


def _stored_items(app) -> list[dict]:
    with app.app_context():
        return list_scans(per_page=50)["items"]


def _assert_download_button(html: bytes, scan_id: str) -> None:
    assert b"Download PDF" in html
    assert _DOWNLOAD_ICON in html
    assert f"/history/{scan_id}/report.pdf" in _report_hrefs(html)


def _assert_no_download_button(html: bytes) -> None:
    assert b"Download PDF" not in html
    assert not _report_hrefs(html)


def _post_stored_scan(client, scan_type: str) -> None:
    """Run one scan of ``scan_type`` with storage consent (browser shape)."""

    payloads = {
        "url": {"url_input": HIGH_RISK_URL},
        "email": PHISHING_EMAIL,
        "message": {"message_input": PHISHING_MESSAGE},
    }
    response = client.post(
        "/scan",
        data={
            "scan_type": scan_type,
            **payloads[scan_type],
            # Browser form: hidden "0" plus the checkbox value "1".
            "save_history": ["0", "1"],
        },
    )
    assert response.status_code == 200


# ---------------------------------------------------------------------------
# Result pages: button present exactly when the scan was stored
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scan_type", ["url", "email", "message"])
def test_result_page_shows_download_pdf_when_scan_saved(client, app, scan_type):
    _post_stored_scan(client, scan_type)

    items = _stored_items(app)
    assert len(items) == 1
    assert items[0]["scan_type"] == scan_type

    # Re-run through the form so we also hold the rendered result page.
    payloads = {
        "url": {"url_input": HIGH_RISK_URL},
        "email": PHISHING_EMAIL,
        "message": {"message_input": PHISHING_MESSAGE},
    }
    page = client.post(
        "/scan",
        data={"scan_type": scan_type, **payloads[scan_type], "save_history": "1"},
    )
    assert page.status_code == 200
    stored_ids = {item["id"] for item in _stored_items(app)}
    hrefs = _report_hrefs(page.data)
    assert len(hrefs) == 1
    href_id = hrefs[0].removeprefix("/history/").removesuffix("/report.pdf")
    # The button must point at a scan that is really stored -- whichever
    # scan this render saved, not a guessed/unsaved id.
    assert href_id in stored_ids
    _assert_download_button(page.data, href_id)


@pytest.mark.parametrize(
    ("scan_type", "extra"),
    [
        ("email", PHISHING_EMAIL),
        ("message", {"message_input": PHISHING_MESSAGE}),
    ],
)
@pytest.mark.parametrize("consent", ["0", None])
def test_result_page_without_consent_has_no_download_button(
    client, app, scan_type, extra, consent
):
    data = {"scan_type": scan_type, **extra}
    if consent is not None:
        data["save_history"] = consent

    page = client.post("/scan", data=data)

    assert page.status_code == 200
    _assert_no_download_button(page.data)
    assert _stored_items(app) == []


def test_url_opt_out_has_no_download_button(client, app):
    page = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": HIGH_RISK_URL, "save_history": "0"},
    )

    assert page.status_code == 200
    _assert_no_download_button(page.data)
    assert _stored_items(app) == []


def test_invalid_url_has_no_download_button(client, app):
    page = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": "not a url", "save_history": "1"},
    )

    assert page.status_code == 400
    _assert_no_download_button(page.data)
    assert _stored_items(app) == []


@pytest.mark.parametrize(
    ("scan_type", "extra"),
    [
        ("url", {"url_input": HIGH_RISK_URL}),
        ("message", {"message_input": PHISHING_MESSAGE}),
    ],
)
def test_result_page_without_saved_scan_id_has_no_button(
    client, app, scan_type, extra, monkeypatch
):
    # save_scan() declined to store (returned None): the route must not
    # fabricate a scan_id for the template, so no button is rendered.
    monkeypatch.setattr("app.routes.main.save_scan", lambda _analysis: None)

    page = client.post(
        "/scan", data={"scan_type": scan_type, **extra, "save_history": "1"}
    )

    assert page.status_code == 200
    _assert_no_download_button(page.data)


def test_empty_result_page_has_no_download_button(client):
    page = client.get("/analysis-result")

    assert page.status_code == 200
    _assert_no_download_button(page.data)


# ---------------------------------------------------------------------------
# History detail, History list and Reports pages
# ---------------------------------------------------------------------------


def _seed_all_types(client, app) -> dict[str, str]:
    for scan_type in ("url", "email", "message"):
        _post_stored_scan(client, scan_type)
    items = _stored_items(app)
    assert len(items) == 3
    return {item["scan_type"]: item["id"] for item in items}


def test_history_detail_shows_download_pdf_for_each_type(client, app):
    ids = _seed_all_types(client, app)

    for scan_type, scan_id in ids.items():
        detail = client.get(f"/history/{scan_id}")
        assert detail.status_code == 200, scan_type
        _assert_download_button(detail.data, scan_id)


def test_history_list_shows_download_pdf_for_every_stored_scan(client, app):
    ids = _seed_all_types(client, app)

    page = client.get("/history")

    assert page.status_code == 200
    assert page.data.count(b"Download PDF") == 3
    assert set(_report_hrefs(page.data)) == {
        f"/history/{scan_id}/report.pdf" for scan_id in ids.values()
    }
    assert _DOWNLOAD_ICON in page.data


def test_reports_page_shows_download_pdf_for_stored_scans(client, app):
    ids = _seed_all_types(client, app)

    page = client.get("/reports")

    assert page.status_code == 200
    assert set(_report_hrefs(page.data)) == {
        f"/history/{scan_id}/report.pdf" for scan_id in ids.values()
    }
    assert _DOWNLOAD_ICON in page.data


# ---------------------------------------------------------------------------
# The button's target: a valid PDF matching the stored scan
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scan_type", ["url", "email", "message"])
def test_download_pdf_matches_stored_scan(client, app, scan_type):
    _post_stored_scan(client, scan_type)
    item = _stored_items(app)[0]

    with app.app_context():
        stored = get_scan(item["id"])
    assert stored is not None

    response = client.get(f"/history/{item['id']}/report.pdf")

    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.data.startswith(b"%PDF")
    assert "attachment" in response.headers.get("Content-Disposition", "")

    text = _pdf_text(response.data)
    assert stored["id"] in text
    assert f"{stored['risk_score']}/100" in text
    assert stored["risk_level"] in text
    assert stored["findings"], "seeded scans are expected to have findings"
    assert stored["findings"][0]["indicator"] in text


def test_download_pdf_for_unknown_scan_returns_404(client):
    assert client.get("/history/SC-TIDAK-ADA/report.pdf").status_code == 404


def test_history_detail_for_unknown_scan_returns_404(client):
    assert client.get("/history/SC-TIDAK-ADA").status_code == 404
