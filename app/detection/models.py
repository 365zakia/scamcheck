"""Data structures shared by the ScamCheck detection modules.

Every finding is intentionally explainable: it carries a stable code, a short
indicator, a human-readable explanation, the module that produced it, and the
risk category/weight used by the scoring layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Finding:
    """A single explainable detection finding."""

    code: str
    indicator: str
    explanation: str
    category: str
    weight: int = 0
    severity: str = "low"
    module: str = "Detection Engine"
    evidence: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "indicator": self.indicator,
            "explanation": self.explanation,
            "category": self.category,
            "weight": self.weight,
            "severity": self.severity,
            "module": self.module,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class RiskAssessment:
    """Aggregated risk result derived from a list of findings."""

    score: int
    level: str
    category_scores: list[dict[str, Any]]
    explanation: str
    recommendations: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.score,
            "risk_level": self.level,
            "category_scores": self.category_scores,
            "explanation": self.explanation,
            "recommendations": self.recommendations,
        }
