"""Tests for email-specific static analysis."""

from app.detection import analyze, build_email_content


def _codes(result):
    return {finding["code"] for finding in result["findings"]}


def test_build_email_content_composes_headers_and_body():
    content = build_email_content(
        "Bank BCA <cs@bca.co.id>", "Verifikasi akun", "Silakan cek aplikasi."
    )

    assert content.startswith("From: Bank BCA <cs@bca.co.id>")
    assert "Subject: Verifikasi akun" in content
    assert content.endswith("Silakan cek aplikasi.")


def test_benign_email_is_low_risk():
    result = analyze(
        "email",
        build_email_content(
            "Rekan Kantor <rekan@example.com>",
            "Rapat besok",
            "Halo, rapat kita besok jam 10 di ruang meeting. Terima kasih.",
        ),
    )

    assert result["valid"] is True
    assert result["risk_assessed"] is True
    assert result["risk_level"] == "Low"
    assert result["risk_score"] < 20


def test_phishing_email_detects_contextual_indicators():
    result = analyze(
        "email",
        build_email_content(
            "Bank BCA <cs@bca-secure.example>",
            "Akun Anda diblokir, verifikasi sekarang",
            (
                "Kami dari bank. Akun Anda diblokir dan akan dihapus. "
                "Kirim kode OTP dan PIN Anda melalui tautan ini, lalu transfer "
                "biaya admin ke rekening 1234567890 segera."
            ),
        ),
    )

    codes = _codes(result)
    assert result["risk_assessed"] is True
    assert result["risk_level"] in {"Medium", "High"}
    assert "email.sender_brand_impersonation" in codes
    assert any(code.startswith("keyword.") for code in codes)
    assert any(code.startswith("social.") for code in codes)


def test_sender_lookalike_domain_is_detected():
    result = analyze(
        "email",
        build_email_content(
            "BCA <cs@bcaa.co.id>", "Informasi", "Mohon periksa aplikasi resmi."
        ),
    )

    codes = _codes(result)
    assert "email.sender_domain_similarity" in codes
    finding = next(
        item
        for item in result["findings"]
        if item["code"] == "email.sender_domain_similarity"
    )
    assert finding["category"] == "domain"
    assert finding["weight"] > 0


def test_official_sender_domain_is_not_flagged_as_lookalike():
    result = analyze(
        "email",
        build_email_content(
            "BCA <cs@bca.co.id>", "Informasi", "Mohon periksa aplikasi resmi."
        ),
    )

    codes = _codes(result)
    assert "email.sender_brand_impersonation" not in codes
    assert "email.sender_domain_similarity" not in codes


def test_invalid_sender_domain_does_not_invalidate_email():
    result = analyze(
        "email",
        build_email_content(
            "Test <test@invalid>", "Halo", "Pesan biasa tanpa tautan."
        ),
    )

    assert result["valid"] is True
    assert result["risk_assessed"] is True
    finding = next(
        item
        for item in result["findings"]
        if item["code"] == "email.sender_domain_invalid"
    )
    assert finding["category"] == "sender"
    assert finding["weight"] == 0


def test_invalid_embedded_url_does_not_invalidate_email():
    result = analyze(
        "email",
        build_email_content(
            "Rekan <rekan@example.com>",
            "Tautan",
            "Silakan cek http://foo untuk informasi.",
        ),
    )

    assert result["valid"] is True
    assert result["risk_assessed"] is True
    assert "embed.invalid_url" in _codes(result)


def test_email_html_is_treated_as_text():
    result = analyze(
        "email",
        build_email_content(
            "Layanan <cs@example.com>",
            "Form",
            '<form><input type="password" name="pin"></form>',
        ),
    )

    assert "email.password_form" in _codes(result)
    # The raw HTML is returned as text for escaped rendering, never executed.
    assert "<form>" in result["content"]
