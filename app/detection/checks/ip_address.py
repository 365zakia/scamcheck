"""Rule 2: detect an IP address used as the URL hostname."""

from ..models import Finding
from ..url_parser import ParsedUrl


NAME = "IP Address Detection"


def run(parsed: ParsedUrl) -> list[Finding]:
    if not parsed.is_ip:
        return []

    version = parsed.ip_version or 4
    return [
        Finding(
            key="ip_hostname",
            name="Hostname berupa alamat IP",
            group="network",
            weight=24,
            severity="High",
            evidence=f"Hostname menggunakan alamat IPv{version}: {parsed.ascii_hostname}.",
            explanation=(
                "URL yang memakai alamat IP langsung tidak menunjukkan nama domain resmi. "
                "Pola ini sering dipakai untuk menghindari pemeriksaan reputasi domain, "
                "tetapi juga dapat muncul pada jaringan internal atau pengujian."
            ),
        )
    ]
