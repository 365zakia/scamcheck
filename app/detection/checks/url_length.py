"""Rule 6: URL length analysis."""

from ..models import Finding
from ..scoring import severity_for_weight
from ..url_parser import ParsedUrl


NAME = "URL Length Analysis"


def run(parsed: ParsedUrl) -> list[Finding]:
    length = len(parsed.raw)
    if length >= 200:
        weight = 14
    elif length >= 150:
        weight = 10
    elif length >= 100:
        weight = 6
    else:
        return []

    return [
        Finding(
            key="long_url",
            name="URL terlalu panjang",
            group="structure",
            weight=weight,
            severity=severity_for_weight(weight),
            evidence=f"Panjang URL: {length} karakter.",
            explanation=(
                "URL yang sangat panjang dapat menyembunyikan domain atau parameter "
                "penting dari pandangan pengguna. Namun URL panjang juga umum pada "
                "layanan sah, sehingga indikator ini ringan."
            ),
        )
    ]
