"""Rule 9: brand impersonation in the hostname."""

from ..brands import BRANDS, official_domains
from ..models import Finding
from ..url_parser import ParsedUrl


NAME = "Brand Impersonation Detection"

_OFFICIAL_DOMAINS = official_domains()


def run(parsed: ParsedUrl) -> list[Finding]:
    if parsed.is_ip:
        return []

    if parsed.registered_domain in _OFFICIAL_DOMAINS:
        return []

    best: dict | None = None

    for label in parsed.labels:
        if not label:
            continue

        label_tokens = set(label.split("-"))
        for brand in BRANDS:
            official = ", ".join(brand["official_domains"])
            for alias in brand["aliases"]:
                alias = alias.lower()
                weight = 0
                match_type = ""

                if label == alias:
                    weight = 30
                    match_type = "exact"
                elif alias in label_tokens:
                    weight = 20
                    match_type = "token"
                elif len(alias) >= 5 and alias in label:
                    weight = 20
                    match_type = "substring"

                if not weight:
                    continue

                candidate = {
                    "label": label,
                    "alias": alias,
                    "brand": brand["name"],
                    "official": official,
                    "weight": weight,
                    "match_type": match_type,
                }
                if best is None or (candidate["weight"], len(candidate["alias"])) > (
                    best["weight"],
                    len(best["alias"]),
                ):
                    best = candidate

    if best is None:
        return []

    if best["match_type"] == "exact":
        evidence = (
            f"Label hostname '{best['label']}' sama dengan nama merek "
            f"{best['brand']} (domain resmi: {best['official']})."
        )
        explanation = (
            "Nama merek muncul sebagai label hostname, tetapi domain registrable "
            "bukan domain resmi merek tersebut. Ini indikator kuat untuk peniruan "
            "merek, meskipun domain resmi dapat memiliki subdomain atau varian lain."
        )
    else:
        evidence = (
            f"Label hostname '{best['label']}' memuat nama merek "
            f"{best['brand']} (domain resmi: {best['official']})."
        )
        explanation = (
            "Nama merek yang disisipkan ke dalam label hostname sering dipakai untuk "
            "meyakinkan korban. Banyak layanan sah juga memakai nama merek pada "
            "subdomain, sehingga temuan ini perlu diverifikasi."
        )

    return [
        Finding(
            key="brand_impersonation",
            name="Peniruan nama merek",
            group="domain",
            weight=best["weight"],
            severity="High" if best["weight"] >= 20 else "Medium",
            evidence=evidence,
            explanation=explanation,
        )
    ]
