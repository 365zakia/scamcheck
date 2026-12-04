"""URL parsing, normalisation, and validation for static analysis.

This module never opens a network connection. ``tldextract`` is configured with
an empty suffix list URL so it only uses the bundled public suffix snapshot.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import tldextract


MAX_URL_LENGTH = 2048

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_SCHEME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_EXPLICIT_SCHEME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_CONTROL_PATTERN = re.compile(r"[\x00-\x1f\x7f]")
_WHITESPACE_PATTERN = re.compile(r"\s")
_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class UrlValidationError(ValueError):
    """Raised when an input cannot be treated as a supported URL."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ParsedUrl:
    """Normalised representation of a URL used by all detection rules."""

    raw: str
    scheme: str
    scheme_explicit: bool
    hostname: str
    ascii_hostname: str
    netloc: str
    port: int | None
    path: str
    query: str
    fragment: str
    display_url: str
    has_userinfo: bool
    username: str
    password: str
    is_ip: bool
    ip_version: int | None
    trailing_dot: bool
    labels: tuple[str, ...]
    suffix: str
    tld: str
    registered_domain: str
    registered_label: str
    subdomain_labels: tuple[str, ...]

    @property
    def subdomain(self) -> str:
        return ".".join(self.subdomain_labels)


def _netloc_for_display(
    hostname: str,
    port: int | None,
    scheme: str,
    ip_version: int | None,
) -> str:
    host = f"[{hostname}]" if ip_version == 6 else hostname
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    if port is not None and not default_port:
        host = f"{host}:{port}"
    return host


def parse_url(raw: str) -> ParsedUrl:
    """Parse and validate a URL without performing any network request.

    The parser accepts ``http`` and ``https`` URLs. A URL without a scheme is
    normalised with ``http://`` for analysis and reported as an indicator by
    the syntax rule.
    """

    if not isinstance(raw, str):
        raise UrlValidationError("invalid_type", "Input URL harus berupa teks.")

    original = raw.strip()
    if not original:
        raise UrlValidationError("empty", "URL tidak boleh kosong.")

    if len(original) > MAX_URL_LENGTH:
        raise UrlValidationError(
            "too_long",
            f"URL melebihi batas {MAX_URL_LENGTH} karakter.",
        )

    text = unicodedata.normalize("NFKC", original)
    if len(text) > MAX_URL_LENGTH:
        raise UrlValidationError(
            "too_long",
            f"URL melebihi batas {MAX_URL_LENGTH} karakter.",
        )

    if _CONTROL_PATTERN.search(text):
        raise UrlValidationError(
            "control_character",
            "URL mengandung karakter kontrol yang tidak diperbolehkan.",
        )

    if _WHITESPACE_PATTERN.search(text):
        raise UrlValidationError(
            "whitespace",
            "URL tidak boleh mengandung spasi atau karakter whitespace.",
        )

    scheme_explicit = bool(_EXPLICIT_SCHEME_PATTERN.match(text))

    if not scheme_explicit:
        if _SCHEME_PATTERN.match(text):
            candidate = text.split(":", 1)[0].lower()
            if candidate in {"http", "https"}:
                raise UrlValidationError(
                    "invalid_url",
                    "Format URL tidak valid. Gunakan bentuk http://host atau https://host.",
                )
            if "." not in candidate:
                raise UrlValidationError(
                    "unsupported_scheme",
                    f"Skema '{candidate}' tidak didukung. Gunakan http:// atau https://.",
                )
            # A dotted prefix followed by ':' is treated as host:port, not as
            # a scheme, so "example.com:8080/path" is normalised below.
        if text.startswith("//"):
            text = f"http:{text}"
        else:
            text = f"http://{text}"

    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise UrlValidationError("invalid_url", "Format URL tidak valid.") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise UrlValidationError(
            "unsupported_scheme",
            f"Skema '{scheme or 'tidak diketahui'}' tidak didukung. Gunakan http:// atau https://.",
        )

    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise UrlValidationError("invalid_port", "Port pada URL tidak valid.") from exc

    if not hostname:
        raise UrlValidationError("missing_hostname", "URL tidak memiliki hostname.")

    hostname = hostname.lower()
    if len(hostname) > 253:
        raise UrlValidationError("invalid_hostname", "Hostname terlalu panjang.")

    trailing_dot = hostname.endswith(".")
    if trailing_dot:
        hostname = hostname[:-1]

    if not hostname:
        raise UrlValidationError("missing_hostname", "URL tidak memiliki hostname.")

    try:
        ip_address = ipaddress.ip_address(hostname)
    except ValueError:
        ip_address = None

    ip_version: int | None = None
    if ip_address is not None:
        ip_version = ip_address.version
        ascii_hostname = str(ip_address)
        labels = (ascii_hostname,)
        suffix = ""
        tld = ""
        registered_domain = ascii_hostname
        registered_label = ascii_hostname
        subdomain_labels: tuple[str, ...] = ()
    else:
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise UrlValidationError(
                "invalid_hostname",
                "Hostname mengandung karakter yang tidak dapat dinormalisasi.",
            ) from exc

        labels = tuple(ascii_hostname.split("."))
        if len(labels) < 2:
            raise UrlValidationError(
                "invalid_hostname",
                "Hostname harus berupa domain lengkap, misalnya example.com.",
            )

        if any(not label for label in labels):
            raise UrlValidationError(
                "invalid_hostname",
                "Hostname memiliki label kosong atau titik ganda.",
            )

        if any(not _LABEL_PATTERN.match(label) for label in labels):
            raise UrlValidationError(
                "invalid_hostname",
                "Hostname mengandung karakter yang tidak valid.",
            )

        if all(label.isdigit() for label in labels):
            raise UrlValidationError(
                "invalid_hostname",
                "Alamat IP pada hostname tidak valid.",
            )

        extracted = _EXTRACTOR(ascii_hostname)
        suffix = extracted.suffix.lower()
        tld = f".{suffix}" if suffix else ""

        if suffix:
            registered_domain = (
                extracted.top_domain_under_public_suffix or ascii_hostname
            ).lower()
            registered_label = extracted.domain.lower()
            subdomain_labels = tuple(
                label for label in extracted.subdomain.lower().split(".") if label
            )
        else:
            # Unknown suffix: keep the analysis deterministic by treating the
            # last two labels as the registrable domain. The syntax rule marks
            # this as an unknown TLD.
            registered_domain = ".".join(labels[-2:]).lower()
            registered_label = labels[-2].lower()
            subdomain_labels = tuple(labels[:-2])

    has_userinfo = parts.username is not None or parts.password is not None
    username = parts.username or ""
    password = parts.password or ""

    display_netloc = _netloc_for_display(
        ascii_hostname,
        port,
        scheme,
        ip_version,
    )
    display_url = urlunsplit(
        (scheme, display_netloc, parts.path, parts.query, parts.fragment)
    )

    return ParsedUrl(
        raw=original,
        scheme=scheme,
        scheme_explicit=scheme_explicit,
        hostname=hostname,
        ascii_hostname=ascii_hostname,
        netloc=parts.netloc,
        port=port,
        path=parts.path,
        query=parts.query,
        fragment=parts.fragment,
        display_url=display_url,
        has_userinfo=has_userinfo,
        username=username,
        password=password,
        is_ip=ip_address is not None,
        ip_version=ip_version,
        trailing_dot=trailing_dot,
        labels=labels,
        suffix=suffix,
        tld=tld,
        registered_domain=registered_domain,
        registered_label=registered_label,
        subdomain_labels=subdomain_labels,
    )
