"""Rule 7: misleading URL structure."""

import re

from ..models import Finding
from ..scoring import severity_for_weight
from ..url_parser import ParsedUrl


NAME = "Misleading URL Structure Detection"

SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "top",
    "xyz",
    "tk",
    "gq",
    "cf",
    "ml",
    "ga",
    "work",
    "click",
    "link",
    "support",
    "live",
    "rest",
    "cam",
    "monster",
    "quest",
    "buzz",
    "icu",
    "bar",
    "sbs",
    "cyou",
    "cfd",
}

_LOGIN_TOKENS = {
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "password",
    "wallet",
}
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_DOUBLE_EXTENSION_RE = re.compile(
    r"\.(?:com|net|org|id|co|pdf|docx?|html?|php)\."
    r"(?:exe|scr|bat|cmd|js|vbs|jar|apk|msi|zip)$",
    re.IGNORECASE,
)
_ENCODED_SEQUENCES = ("%2f", "%5c", "%00", "%2e%2e", "%40", "%3a", "%09")


def run(parsed: ParsedUrl) -> list[Finding]:
    findings: list[Finding] = []

    if parsed.has_userinfo:
        findings.append(
            Finding(
                key="userinfo_in_url",
                name="URL memuat bagian userinfo",
                group="structure",
                weight=12,
                severity=severity_for_weight(12),
                evidence="Terdapat bagian sebelum '@' yang dapat berisi userinfo.",
                explanation=(
                    "Bagian sebelum '@' dapat menampilkan teks yang menyerupai domain, "
                    "sementara host yang sebenarnya berada setelah '@'. Kredensial pada "
                    "URL juga berisiko terekspos."
                ),
            )
        )

    if parsed.suffix and parsed.suffix in SUSPICIOUS_TLDS:
        findings.append(
            Finding(
                key="suspicious_tld",
                name="Akhiran domain sering disalahgunakan",
                group="structure",
                weight=6,
                severity=severity_for_weight(6),
                evidence=f"Akhiran domain: .{parsed.suffix}.",
                explanation=(
                    "Sebagian akhiran domain murah atau gratis sering dipakai pada "
                    "kampanye phishing. Banyak situs sah juga memakainya, sehingga "
                    "indikator ini hanya ringan."
                ),
            )
        )

    path_lower = parsed.path.lower()
    path_segments = [segment for segment in path_lower.split("/") if segment]
    path_tokens = set(_TOKEN_RE.findall(path_lower))
    if len(path_segments) >= 2 and path_tokens & _LOGIN_TOKENS:
        findings.append(
            Finding(
                key="deep_login_path",
                name="Struktur path menyerupai halaman login",
                group="structure",
                weight=4,
                severity=severity_for_weight(4),
                evidence=f"Path: {parsed.path[:120]}.",
                explanation=(
                    "Path bertingkat dengan kata seperti login/verify/account sering "
                    "dipakai untuk meniru alur autentikasi. Ini bukan bukti pasti."
                ),
            )
        )

    if _DOUBLE_EXTENSION_RE.search(path_lower):
        findings.append(
            Finding(
                key="double_extension",
                name="Path memiliki ekstensi ganda",
                group="structure",
                weight=8,
                severity=severity_for_weight(8),
                evidence=f"Path: {parsed.path[:120]}.",
                explanation=(
                    "Ekstensi ganda seperti .pdf.exe dapat menipu pengguna tentang jenis "
                    "berkas yang akan diunduh. ScamCheck tidak mengunduh berkas tersebut."
                ),
            )
        )

    combined = f"{path_lower}?{parsed.query.lower()}"
    encoded = [sequence for sequence in _ENCODED_SEQUENCES if sequence in combined]
    if encoded:
        findings.append(
            Finding(
                key="encoded_path_separators",
                name="Path memuat karakter encoded mencurigakan",
                group="structure",
                weight=4,
                severity=severity_for_weight(4),
                evidence="Urutan encoded ditemukan: " + ", ".join(encoded) + ".",
                explanation=(
                    "Encoding pada pemisah path atau karakter kontrol dapat menyamarkan "
                    "struktur URL dari pembaca manusia."
                ),
            )
        )

    if "//" in parsed.path:
        findings.append(
            Finding(
                key="double_slash_path",
                name="Path mengandung garis miring ganda",
                group="structure",
                weight=4,
                severity=severity_for_weight(4),
                evidence=f"Path: {parsed.path[:120]}.",
                explanation=(
                    "Garis miring ganda pada path dapat menandakan upaya pengalihan "
                    "atau struktur URL yang tidak lazim."
                ),
            )
        )

    return findings
