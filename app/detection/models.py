"""Data structures shared by the ScamCheck detection modules.

Every finding is intentionally explainable. Both detection engines share a
single :class:`Finding` type; it accepts *either* construction style so the
multi-channel engine (HEAD) and the static URL engine (incoming) can coexist
without duplicating the class:

* HEAD style: ``Finding(code=..., indicator=..., explanation=..., category=...,
  weight=..., severity=..., module=..., evidence=..., metadata=...)``
* incoming style: ``Finding(key=..., name=..., group=..., weight=...,
  severity=..., evidence=..., explanation=...)``

``to_dict()`` returns every field. Scoring adds ``contribution``/``capped``;
consumers read the keys they need. Severity casing is preserved as provided
(HEAD uses ``low``/``medium``/``high``; the URL engine uses
``Low``/``Medium``/``High``); it is intentionally not normalised here.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Finding:
    """A single explainable detection finding (shared by both engines)."""

    # HEAD fields
    code: str = ""
    indicator: str = ""
    explanation: str = ""
    category: str = ""
    weight: int = 0
    severity: str = "low"
    module: str = "Detection Engine"
    evidence: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    # incoming fields
    key: str = ""
    name: str = ""
    group: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return all fields; callers read only the keys they need."""
        return asdict(self)


@dataclass(frozen=True)
class RiskAssessment:
    """Aggregated risk result derived from a list of findings (HEAD)."""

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
