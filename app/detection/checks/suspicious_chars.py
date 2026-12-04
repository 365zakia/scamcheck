"""Rule 3: suspicious characters and hostname obfuscation."""

from ..models import Finding
from ..scoring import severity_for_weight
from ..url_parser import ParsedUrl


NAME = "Suspicious Character Detection"

_ZERO_WIDTH = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\u200e",
    "\u200f",
    "\u2060",
    "\ufeff",
}


def _has_mixed_scripts(hostname: str) -> bool:
    scripts: set[str] = set()
    for character in hostname:
        codepoint = ord(character)
        if 0x0400 <= codepoint <= 0x04FF:
            scripts.add("Cyrillic")
        elif 0x0370 <= codepoint <= 0x03FF:
            scripts.add("Greek")
        elif character.isascii() and character.isalpha():
            scripts.add("Latin")
    return "Latin" in scripts and bool(scripts & {"Cyrillic", "Greek"})


def run(parsed: ParsedUrl) -> list[Finding]:
    findings: list[Finding] = []

    zero_width_found = [character for character in parsed.raw if character in _ZERO_WIDTH]
    if zero_width_found:
        findings.append(
            Finding(
                key="zero_width_characters",
                name="Karakter zero-width pada URL",
                group="lexical",
                weight=10,
                severity=severity_for_weight(10),
                evidence=f"Ditemukan {len(zero_width_found)} karakter zero-width.",
                explanation=(
                    "Karakter tak terlihat dapat membuat tampilan URL berbeda dari "
                    "tujuan sebenarnya. Ini indikator kuat untuk penyamaran, tetapi "
                    "tetap perlu dikonfirmasi."
                ),
            )
        )

    punycode_labels = [
        label for label in parsed.labels if label.startswith("xn--")
    ]
    if punycode_labels:
        findings.append(
            Finding(
                key="punycode_hostname",
                name="Hostname menggunakan Punycode",
                group="lexical",
                weight=8,
                severity=severity_for_weight(8),
                evidence="Label Punycode: " + ", ".join(punycode_labels[:3]) + ".",
                explanation=(
                    "Punycode merepresentasikan karakter non-ASCII. Ini normal pada "
                    "domain internasional, tetapi juga dapat dipakai untuk homograph "
                    "atau peniruan visual."
                ),
            )
        )

    if not parsed.is_ip and _has_mixed_scripts(parsed.hostname):
        findings.append(
            Finding(
                key="mixed_scripts",
                name="Hostname mencampur aksara",
                group="lexical",
                weight=10,
                severity=severity_for_weight(10),
                evidence="Hostname memuat huruf Latin bersama aksara Cyrillic atau Greek.",
                explanation=(
                    "Pencampuran aksara dapat menghasilkan karakter yang terlihat mirip "
                    "dengan huruf Latin (homograph) dan menipu pengguna."
                ),
            )
        )

    hyphen_count = parsed.ascii_hostname.count("-")
    if not parsed.is_ip and hyphen_count >= 3:
        findings.append(
            Finding(
                key="excessive_hyphens",
                name="Hostname memuat banyak tanda hubung",
                group="lexical",
                weight=4,
                severity=severity_for_weight(4),
                evidence=f"Ditemukan {hyphen_count} tanda hubung pada hostname.",
                explanation=(
                    "Banyak tanda hubung sering dipakai untuk menyisipkan nama merek "
                    "atau kata pemikat ke dalam hostname. Banyak domain sah juga "
                    "menggunakan tanda hubung, sehingga indikator ini ringan."
                ),
            )
        )

    if "\\" in parsed.raw:
        findings.append(
            Finding(
                key="backslash_character",
                name="Karakter backslash pada URL",
                group="lexical",
                weight=6,
                severity=severity_for_weight(6),
                evidence="URL mengandung karakter '\\'.",
                explanation=(
                    "Backslash bukan pemisah standar pada URL dan dapat membuat parser "
                    "yang berbeda menafsirkan alamat secara berbeda."
                ),
            )
        )

    return findings
