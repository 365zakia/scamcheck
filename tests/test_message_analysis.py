"""Tests for message-specific static analysis (SMS/WhatsApp/Telegram)."""

from app.detection import analyze


def _codes(result):
    return {finding["code"] for finding in result["findings"]}


def test_benign_message_is_low_risk():
    result = analyze(
        "message",
        "Halo, rapat kita besok jam 10 di ruang meeting. Terima kasih.",
    )

    assert result["valid"] is True
    assert result["risk_assessed"] is True
    assert result["risk_level"] == "Low"


def test_scam_message_detects_credential_and_payment_context():
    result = analyze(
        "message",
        (
            "Selamat! Anda menang undian. Kirim OTP dan PIN Anda, lalu "
            "transfer biaya admin ke rekening 1234567890 melalui "
            "http://bit.ly/abc segera."
        ),
    )

    codes = _codes(result)
    assert result["risk_assessed"] is True
    assert result["risk_level"] in {"Medium", "High"}
    assert any(code.startswith("keyword.") for code in codes)
    assert "message.account_number" in codes


def test_sender_impersonation_is_detected():
    result = analyze(
        "message",
        "Kirim kode OTP Anda untuk membuka blokir akun.",
        sender="BCA",
        platform="WhatsApp",
    )

    assert "message.sender_impersonation" in _codes(result)
    assert result["platform"] == "WhatsApp"


def test_direct_contact_link_is_detected():
    result = analyze(
        "message",
        "Hubungi admin di https://wa.me/6281234567890 untuk info.",
    )

    assert "message.direct_contact_link" in _codes(result)


def test_government_impersonation_scenario_is_detected():
    result = analyze(
        "message",
        (
            "Pemerintah akan menyalurkan bansos. Klik link berikut dan "
            "kirim data Anda: http://bansos-palsu.example/klaim"
        ),
    )

    assert "id.government_scam" in _codes(result)


def test_platform_alone_does_not_raise_risk():
    result = analyze("message", "Halo, apa kabar?", platform="Telegram")

    assert result["risk_level"] == "Low"
    assert result["platform"] == "Telegram"
