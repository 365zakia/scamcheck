"""Rule 1: URL syntax and normalisation indicators."""

from ..models import Finding
from ..scoring import severity_for_weight
from ..url_parser import ParsedUrl


NAME = "URL Syntax Analysis"

_COMMON_PORTS = {80, 443, 8080, 8443}


def run(parsed: ParsedUrl) -> list[Finding]:
    findings: list[Finding] = []

    if not parsed.scheme_explicit:
        findings.append(
            Finding(
                key="missing_scheme",
                name="Skema URL tidak ditulis",
                group="syntax",
                weight=4,
                severity=severity_for_weight(4),
                evidence="Input tidak memiliki awalan http:// atau https://.",
                explanation=(
                    "URL tanpa skema dinormalisasi ke http:// untuk dianalisis. "
                    "Kebiasaan menuliskan URL tanpa skema dapat menyamarkan tujuan sebenarnya."
                ),
            )
        )

    if parsed.port is not None and parsed.port not in _COMMON_PORTS:
        findings.append(
            Finding(
                key="unusual_port",
                name="Port jaringan tidak umum",
                group="syntax",
                weight=4,
                severity=severity_for_weight(4),
                evidence=f"Port yang digunakan: {parsed.port}.",
                explanation=(
                    "Port selain 80/443/8080/8443 lebih jarang digunakan pada situs publik "
                    "dan kadang dipakai untuk menghindari pemantauan."
                ),
            )
        )

    if parsed.trailing_dot:
        findings.append(
            Finding(
                key="trailing_dot",
                name="Hostname diakhiri titik",
                group="syntax",
                weight=4,
                severity=severity_for_weight(4),
                evidence="Hostname memiliki titik di akhir (trailing dot).",
                explanation=(
                    "Trailing dot dapat mengubah cara sebagian alat menampilkan atau "
                    "membandingkan domain."
                ),
            )
        )

    if not parsed.is_ip and not parsed.suffix:
        findings.append(
            Finding(
                key="unknown_suffix",
                name="Akhiran domain tidak dikenali",
                group="syntax",
                weight=4,
                severity=severity_for_weight(4),
                evidence=(
                    "Akhiran domain tidak ditemukan dalam public suffix snapshot: "
                    f"{parsed.registered_domain}."
                ),
                explanation=(
                    "Akhiran domain yang tidak dikenal dapat menandakan domain baru, "
                    "salah ketik, atau konfigurasi yang tidak lazim. Bukan bukti pasti."
                ),
            )
        )

    return findings
