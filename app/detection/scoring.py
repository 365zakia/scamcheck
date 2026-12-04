"""Risk scoring for ScamCheck URL analysis.

The score is deliberately kept separate from Flask and from the individual
detection rules. Each rule returns a raw weight; this module applies a cap per
correlated group so related indicators cannot inflate the score indefinitely.

Group caps sum to 100:
    syntax 6 + network 24 + lexical 16 + structure 24 + domain 30 = 100

Risk levels:
    0-29   Low
    30-59  Medium
    60-100 High
"""

from __future__ import annotations

from .models import Finding


GROUP_CAPS = {
    "syntax": 6,
    "network": 24,
    "lexical": 16,
    "structure": 24,
    "domain": 30,
}

GROUP_LABELS = {
    "syntax": "Sintaks URL",
    "network": "Jaringan/IP",
    "lexical": "Leksikal",
    "structure": "Struktur URL",
    "domain": "Domain dan merek",
}


def severity_for_weight(weight: int) -> str:
    """Map a rule weight to a human-readable severity."""

    if weight >= 20:
        return "High"
    if weight >= 10:
        return "Medium"
    if weight > 0:
        return "Low"
    return "Info"


def classify_score(score: int) -> tuple[str, str, str]:
    """Return ``(level, css_class, label)`` for a 0-100 score."""

    score = max(0, min(100, int(score)))
    if score < 30:
        return "Low", "low", "Rendah"
    if score < 60:
        return "Medium", "medium", "Sedang"
    return "High", "high", "Tinggi"


def apply_scoring(findings: list[Finding]) -> dict:
    """Apply group caps and return the scored result.

    Within a group, the strongest rules receive capacity first. This prevents a
    weak, correlated rule from consuming the cap before a stronger indicator
    such as brand impersonation.
    """

    contributions = [0 for _ in findings]
    grouped: dict[str, list[int]] = {}
    for index, finding in enumerate(findings):
        grouped.setdefault(finding.group, []).append(index)

    group_scores: dict[str, int] = {group: 0 for group in GROUP_CAPS}

    for group, indexes in grouped.items():
        cap = GROUP_CAPS.get(group, 0)
        used = 0
        for index in sorted(
            indexes,
            key=lambda i: (-findings[i].weight, i),
        ):
            remaining = max(0, cap - used)
            contribution = min(max(0, findings[index].weight), remaining)
            contributions[index] = contribution
            used += contribution
        group_scores[group] = used

    score = min(100, max(0, sum(contributions)))
    level, risk_class, label = classify_score(score)

    indicators = []
    for index, finding in enumerate(findings):
        item = finding.to_dict()
        item["contribution"] = contributions[index]
        item["capped"] = contributions[index] < finding.weight
        indicators.append(item)

    breakdown = [
        {
            "group": group,
            "label": GROUP_LABELS.get(group, group),
            "score": group_scores.get(group, 0),
            "cap": cap,
        }
        for group, cap in GROUP_CAPS.items()
    ]

    return {
        "score": score,
        "level": level,
        "risk_class": risk_class,
        "risk_label": label,
        "indicators": indicators,
        "group_scores": group_scores,
        "score_breakdown": breakdown,
    }
