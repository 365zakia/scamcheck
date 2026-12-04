"""Rule 5: excessive subdomain depth."""

from ..models import Finding
from ..scoring import severity_for_weight
from ..url_parser import ParsedUrl


NAME = "Excessive Subdomain Detection"


def run(parsed: ParsedUrl) -> list[Finding]:
    if parsed.is_ip:
        return []

    count = len(parsed.subdomain_labels)
    if count < 3:
        return []

    weight = 14 if count >= 5 else 8
    return [
        Finding(
            key="excessive_subdomains",
            name="Subdomain berlebihan",
            group="structure",
            weight=weight,
            severity=severity_for_weight(weight),
            evidence=(
                f"Ditemukan {count} label subdomain: {parsed.subdomain}."
            ),
            explanation=(
                "Subdomain yang banyak dapat menggeser domain utama ke kanan dan "
                "membuat alamat terlihat seolah-olah milik organisasi lain. "
                "Banyak subdomain juga dapat sah pada layanan besar."
            ),
        )
    ]
