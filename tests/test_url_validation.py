"""Tests for URL parsing, normalisation, and validation."""

import pytest

from app.detection import UrlValidationError, parse_url


def test_valid_https_url_is_parsed():
    parsed = parse_url("https://www.example.com/login?next=home")

    assert parsed.scheme == "https"
    assert parsed.scheme_explicit is True
    assert parsed.ascii_hostname == "www.example.com"
    assert parsed.registered_domain == "example.com"
    assert parsed.subdomain == "www"
    assert parsed.path == "/login"
    assert parsed.query == "next=home"
    assert parsed.display_url == "https://www.example.com/login?next=home"
    assert parsed.is_ip is False


def test_url_without_scheme_is_normalised():
    parsed = parse_url("example.com/login")

    assert parsed.scheme_explicit is False
    assert parsed.scheme == "http"
    assert parsed.display_url == "http://example.com/login"


def test_url_without_scheme_and_with_port_is_normalised():
    parsed = parse_url("example.com:8080/login")

    assert parsed.scheme_explicit is False
    assert parsed.scheme == "http"
    assert parsed.port == 8080
    assert parsed.display_url == "http://example.com:8080/login"


def test_url_without_scheme_and_invalid_port_is_rejected():
    with pytest.raises(UrlValidationError) as exc_info:
        parse_url("example.com:abc/login")

    assert exc_info.value.code == "invalid_port"


def test_ipv4_host_is_detected():
    parsed = parse_url("http://192.168.10.5/login")

    assert parsed.is_ip is True
    assert parsed.ip_version == 4
    assert parsed.ascii_hostname == "192.168.10.5"


def test_ipv6_host_is_detected():
    parsed = parse_url("http://[2001:db8::1]/")

    assert parsed.is_ip is True
    assert parsed.ip_version == 6
    assert parsed.display_url == "http://[2001:db8::1]/"


def test_userinfo_is_removed_from_display_url():
    parsed = parse_url("https://user:secret@example.com/account")

    assert parsed.has_userinfo is True
    assert parsed.username == "user"
    assert parsed.password == "secret"
    assert "secret" not in parsed.display_url
    assert parsed.display_url == "https://example.com/account"


def test_trailing_dot_is_recorded_and_removed_from_host():
    parsed = parse_url("https://example.com./login")

    assert parsed.trailing_dot is True
    assert parsed.ascii_hostname == "example.com"
    assert parsed.display_url == "https://example.com/login"


def test_idn_host_is_converted_to_punycode():
    parsed = parse_url("https://bücher.com/")

    assert parsed.ascii_hostname == "xn--bcher-kva.com"
    assert "xn--bcher-kva" in parsed.labels


@pytest.mark.parametrize(
    ("url", "code"),
    [
        ("", "empty"),
        ("   ", "empty"),
        ("not a url", "whitespace"),
        ("javascript:alert(1)", "unsupported_scheme"),
        ("ftp://example.com/file", "unsupported_scheme"),
        ("http://", "missing_hostname"),
        ("http://example.com:abc", "invalid_port"),
        ("http://256.256.256.256/", "invalid_hostname"),
        ("http://example/", "invalid_hostname"),
        ("http://-bad.example/", "invalid_hostname"),
        ("http://exa_mple.com/", "invalid_hostname"),
    ],
)
def test_invalid_urls_are_rejected(url, code):
    with pytest.raises(UrlValidationError) as exc_info:
        parse_url(url)

    assert exc_info.value.code == code


def test_url_over_max_length_is_rejected():
    with pytest.raises(UrlValidationError) as exc_info:
        parse_url("https://example.com/" + ("a" * 2100))

    assert exc_info.value.code == "too_long"


def test_control_character_is_rejected():
    with pytest.raises(UrlValidationError) as exc_info:
        parse_url("https://example.com/\x00")

    assert exc_info.value.code == "control_character"
