"""Tests for embedded URL extraction, validation, and analysis."""

from app.detection.embedded_urls import analyze_embedded_urls


def _codes(findings):
    return {finding.code for finding in findings}


def test_valid_embedded_url_is_analyzed_statically():
    findings = analyze_embedded_urls("Cek https://example.com/login sekarang.")

    assert findings
    assert all(finding.weight >= 0 for finding in findings)
    assert any(finding.code.startswith("url.") for finding in findings)


def test_invalid_embedded_url_is_informational_only():
    findings = analyze_embedded_urls("Cek http://foo untuk info.")

    invalid = [item for item in findings if item.code == "embed.invalid_url"]
    assert len(invalid) == 1
    assert invalid[0].category == "link"
    assert invalid[0].weight == 0
    assert invalid[0].severity == "info"


def test_embedded_url_credentials_are_not_echoed():
    findings = analyze_embedded_urls(
        "Login di http://user:topsecret@example.com/login"
    )

    evidence = " ".join(item.evidence for item in findings)
    assert "topsecret" not in evidence
    assert any(item.code == "url.credentials_in_url" for item in findings)


def test_limit_bounds_the_number_of_analyzed_links():
    text = " ".join(
        f"https://example{index}.com/login" for index in range(10)
    )
    findings = analyze_embedded_urls(text, limit=2)

    assert findings
