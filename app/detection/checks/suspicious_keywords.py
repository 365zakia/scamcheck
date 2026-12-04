"""Rule 4: suspicious phishing keywords in hostname, path, or query."""

import re
from urllib.parse import unquote

from ..models import Finding
from ..scoring import severity_for_weight
from ..url_parser import ParsedUrl


NAME = "Suspicious Keyword Detection"

KEYWORDS = (
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "password",
    "passwd",
    "wallet",
    "bonus",
    "promo",
    "hadiah",
    "otp",
    "block",
    "suspend",
    "confirm",
    "claim",
    "refund",
    "gift",
    "free",
    "urgent",
    "verifikasi",
    "konfirmasi",
    "blokir",
    "menang",
    "transfer",
    "paket",
    "resi",
    "kurir",
    "pajak",
    "denda",
    "admin",
    "support",
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokens(value: str) -> set[str]:
    decoded = unquote(value, errors="ignore").lower()
    return set(_TOKEN_RE.findall(decoded))


def run(parsed: ParsedUrl) -> list[Finding]:
    hostname_tokens = _tokens(parsed.ascii_hostname)
    path_tokens = _tokens(parsed.path)
    query_tokens = _tokens(parsed.query)

    all_tokens = hostname_tokens | path_tokens | query_tokens
    matched = [keyword for keyword in KEYWORDS if keyword in all_tokens]
    if not matched:
        return []

    locations = []
    for keyword in matched:
        where = []
        if keyword in hostname_tokens:
            where.append("hostname")
        if keyword in path_tokens:
            where.append("path")
        if keyword in query_tokens:
            where.append("query")
        locations.append(f"{keyword} ({'/'.join(where) or 'URL'})")

    weight = min(12, 3 * len(matched))
    return [
        Finding(
            key="suspicious_keywords",
            name="Kata kunci mencurigakan",
            group="lexical",
            weight=weight,
            severity=severity_for_weight(weight),
            evidence="Kata kunci terdeteksi: " + ", ".join(locations) + ".",
            explanation=(
                "Kata-kata seperti login, verifikasi, atau hadiah sering muncul pada "
                "kampanye phishing. Kata yang sama juga lazim pada situs sah, sehingga "
                "temuan ini hanya bernilai ringan sampai sedang."
            ),
        )
    ]
