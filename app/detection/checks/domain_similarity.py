"""Rule 8: domain similarity to known brands (typosquatting heuristic)."""

from rapidfuzz import fuzz

from ..brands import BRANDS, official_domains
from ..models import Finding
from ..scoring import severity_for_weight
from ..url_parser import ParsedUrl


NAME = "Domain Similarity Detection"

_OFFICIAL_DOMAINS = official_domains()


def run(parsed: ParsedUrl) -> list[Finding]:
    if parsed.is_ip or not parsed.registered_label:
        return []

    if parsed.registered_domain in _OFFICIAL_DOMAINS:
        return []

    target_label = parsed.registered_label.lower()
    best: dict | None = None

    for brand in BRANDS:
        for official in brand["official_domains"]:
            official_label = official.split(".")[0].lower()
            if target_label == official_label:
                # Exact label on a different suffix is handled by the brand rule.
                continue

            ratio = float(fuzz.ratio(target_label, official_label))
            if ratio < 80:
                continue

            length_difference = abs(len(target_label) - len(official_label))
            if length_difference > max(2, len(official_label) // 2):
                continue

            if ratio >= 92:
                weight = 15
            elif ratio >= 86:
                weight = 10
            else:
                weight = 6

            candidate = {
                "brand": brand["name"],
                "official": official,
                "ratio": ratio,
                "weight": weight,
            }
            if best is None or (candidate["ratio"], candidate["weight"]) > (
                best["ratio"],
                best["weight"],
            ):
                best = candidate

    if best is None:
        return []

    return [
        Finding(
            key="domain_similarity",
            name="Domain mirip merek resmi",
            group="domain",
            weight=best["weight"],
            severity=severity_for_weight(best["weight"]),
            evidence=(
                f"'{parsed.registered_domain}' memiliki kemiripan {best['ratio']:.0f}% "
                f"dengan domain resmi {best['official']} ({best['brand']})."
            ),
            explanation=(
                "Kemiripan label domain dapat menandakan typosquatting atau peniruan "
                "merek. RapidFuzz membandingkan label secara lokal; kemiripan tinggi "
                "tetap bukan bukti pasti."
            ),
        )
    ]
