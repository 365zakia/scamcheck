"""End-to-end scenarios for the three scanners (Tahap 2.2).

Expected scores/levels below were taken from actual engine runs during
development; the assertions check the *direction* (Low/Medium/High and
invalid) plus, where deterministic, the exact engine score, so a future
rule change that silently alters a scenario fails loudly here.
"""

import pytest

from app.detection import analyze, build_email_content
from app.services.scan_service import analyze_url_input


# --- URL Scanner ------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected_status", "expected_score", "expected_level"),
    [
        ("https://www.example.com/", "completed", 0, "Low"),
        ("https://s3.amazonaws.com/", "completed", 0, "Low"),
        ("https://www.googleapis.com/", "completed", 0, "Low"),
        ("http://192.168.10.5/login/verify", "completed", 34, "Medium"),
        (
            "http://paypal.com.a.b.c.evil.xyz/login/verify/account/update/bonus?otp=transfer",
            "completed",
            66,
            "High",
        ),
        ("not a url", "invalid", None, None),
        ("", "invalid", None, None),
    ],
)
def test_url_scanner_scenarios(url, expected_status, expected_score, expected_level):
    result = analyze_url_input(url)
    assert result["analysis_status"] == expected_status
    assert result["risk_score"] == expected_score
    assert result["risk_level"] == expected_level


def test_url_scanner_via_http_api_and_form(client):
    api = client.post(
        "/api/scan",
        json={"scan_type": "url", "url_input": "https://www.example.com/"},
    )
    assert api.status_code == 200
    assert api.get_json()["risk_level"] == "Low"

    form = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": "https://www.example.com/", "save_history": "0"},
    )
    assert form.status_code == 200
    assert b"Risiko Rendah" in form.data


# --- Email Scanner ----------------------------------------------------------

EMAIL_CASES = [
    # (sender, subject, body, expected_level)
    ("Layanan Resmi <cs@example.com>", "Konfirmasi rapat", "Halo, rapat kita besok jam 10 di ruang meeting.", "Low"),
    ("Bank BCA <cs@bca-secure.example>", "Verifikasi akun", "Kirim OTP Anda melalui tautan ini.", "Medium"),
    ("cs@bca.co.id", "Verifikasi akun Anda", "Klik https://paypal.com.evil.com/login dan kirim OTP sekarang juga.", "Medium"),
    ("hr@perusahaan.example", "Panggilan interview", "Anda lolos seleksi. Bayar biaya reservasi Rp250000 hari ini atau kuota hangus.", "Medium"),
]


@pytest.mark.parametrize(("sender", "subject", "body", "expected"), EMAIL_CASES)
def test_email_scanner_scenarios(sender, subject, body, expected):
    content = build_email_content(sender, subject, body)
    result = analyze("email", content)
    assert result["valid"] and result["risk_assessed"]
    assert result["risk_level"] == expected


def test_email_scanner_via_http_api(client):
    response = client.post(
        "/api/scan",
        json={
            "scan_type": "email",
            "email_sender": "Bank BCA <cs@bca-secure.example>",
            "email_subject": "Verifikasi akun",
            "email_input": "Kirim OTP Anda melalui tautan ini.",
        },
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["analysis_status"] == "completed"
    assert data["risk_score"] >= 20
    assert data["findings"]


# --- Message Scanner --------------------------------------------------------

MESSAGE_CASES = [
    ("Halo, rapat kita besok jam 10 di ruang meeting.", "Low"),
    ("Selamat! Anda menang undian. Klik http://bit.ly/abc dan kirim OTP untuk klaim hadiah.", "High"),
    ("Akun Anda akan diblokir dalam 30 menit. Segera transfer biaya verifikasi ke rekening 1234567890.", "Medium"),
    ("Paket Anda tertahan di gudang. Bayar ongkir tambahan lewat tautan ini hari ini: https://jne-palsu.example.com/lacak", "High"),
]


@pytest.mark.parametrize(("message", "expected"), MESSAGE_CASES)
def test_message_scanner_scenarios(message, expected):
    result = analyze("message", message)
    assert result["valid"] and result["risk_assessed"]
    assert result["risk_level"] == expected


def test_message_scanner_via_http_api(client):
    response = client.post(
        "/api/scan",
        json={
            "scan_type": "message",
            "message_input": "Anda menang undian. Kirim OTP lalu transfer biaya admin.",
            "message_sender": "Hadiah Resmi",
            "message_platform": "WhatsApp",
        },
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["analysis_status"] == "completed"
    assert data["risk_score"] >= 20
