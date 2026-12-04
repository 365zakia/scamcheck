"""Tests for the nine static URL detection rules."""

from app.detection import analyze_url


def _keys(result):
    return {indicator["key"] for indicator in result["scored"]["indicators"]}


def _indicator(result, key):
    return next(
        indicator
        for indicator in result["scored"]["indicators"]
        if indicator["key"] == key
    )


def test_normal_url_has_no_indicators():
    result = analyze_url("https://www.example.com/")

    assert result["scored"]["score"] == 0
    assert result["scored"]["level"] == "Low"
    assert result["scored"]["indicators"] == []
    assert len(result["checks"]) == 9


def test_ip_address_hostname_is_detected():
    result = analyze_url("http://192.168.10.5/login/verify")

    assert "ip_hostname" in _keys(result)
    indicator = _indicator(result, "ip_hostname")
    assert indicator["contribution"] == 24
    assert indicator["severity"] == "High"
    assert result["scored"]["score"] >= 30
    assert result["scored"]["level"] == "Medium"


def test_suspicious_keywords_are_detected():
    result = analyze_url("https://example.com/secure-login-verify")

    assert "suspicious_keywords" in _keys(result)
    indicator = _indicator(result, "suspicious_keywords")
    assert indicator["weight"] == 9
    assert result["scored"]["level"] == "Low"


def test_excessive_subdomains_are_detected():
    result = analyze_url("https://a.b.c.example.com/")

    assert "excessive_subdomains" in _keys(result)
    assert _indicator(result, "excessive_subdomains")["weight"] == 8
    assert result["scored"]["score"] == 8


def test_multiple_indicators_can_produce_high_risk():
    result = analyze_url(
        "http://paypal.com.a.b.c.evil.xyz/login/verify/account/update/bonus?otp=transfer"
    )

    keys = _keys(result)
    assert "brand_impersonation" in keys
    assert "suspicious_keywords" in keys
    assert "excessive_subdomains" in keys
    assert "suspicious_tld" in keys
    assert result["scored"]["score"] >= 60
    assert result["scored"]["level"] == "High"


def test_domain_similarity_is_detected():
    result = analyze_url("https://paypa1.com/")

    assert "domain_similarity" in _keys(result)
    indicator = _indicator(result, "domain_similarity")
    assert indicator["weight"] == 6
    assert indicator["evidence"]


def test_brand_impersonation_is_detected():
    result = analyze_url("https://paypal.com.evil.com/login")

    assert "brand_impersonation" in _keys(result)
    indicator = _indicator(result, "brand_impersonation")
    assert indicator["weight"] == 30
    assert indicator["severity"] == "High"
    assert indicator["contribution"] == 30


def test_official_brand_domain_is_not_flagged_as_impersonation():
    result = analyze_url("https://www.bca.co.id/login")

    keys = _keys(result)
    assert "brand_impersonation" not in keys
    assert "domain_similarity" not in keys
    assert result["scored"]["level"] == "Low"


def test_punycode_is_detected_as_suspicious_character():
    result = analyze_url("https://xn--bcher-kva.com/")

    assert "punycode_hostname" in _keys(result)


def test_userinfo_is_detected_as_misleading_structure():
    result = analyze_url("https://user:pass@example.com/")

    assert "userinfo_in_url" in _keys(result)
    assert _indicator(result, "userinfo_in_url")["weight"] == 12


def test_encoded_path_is_detected():
    result = analyze_url("https://example.com/%2f%2e%2e")

    assert "encoded_path_separators" in _keys(result)


def test_long_url_is_detected():
    result = analyze_url("https://example.com/" + ("a" * 210))

    assert "long_url" in _keys(result)
    assert _indicator(result, "long_url")["weight"] == 14


def test_missing_scheme_is_detected():
    result = analyze_url("example.com")

    assert "missing_scheme" in _keys(result)
    assert _indicator(result, "missing_scheme")["weight"] == 4


def test_unusual_port_is_detected():
    result = analyze_url("http://example.com:8081/")

    assert "unusual_port" in _keys(result)


def test_trailing_dot_is_detected():
    result = analyze_url("http://example.com./")

    assert "trailing_dot" in _keys(result)


def test_unknown_suffix_is_detected():
    result = analyze_url("https://example.zzz/")

    assert "unknown_suffix" in _keys(result)


def test_contributions_sum_to_score_and_never_exceed_100():
    result = analyze_url(
        "http://paypal.com.a.b.c.evil.xyz/login/verify/account/update/bonus?otp=transfer"
    )
    scored = result["scored"]

    assert sum(item["contribution"] for item in scored["indicators"]) == scored["score"]
    assert 0 <= scored["score"] <= 100
