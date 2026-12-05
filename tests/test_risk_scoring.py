"""Tests for multi-channel risk scoring thresholds and de-duplication."""

from app.detection.models import Finding
from app.detection.risk_scoring import HIGH_THRESHOLD, MEDIUM_THRESHOLD, assess_risk


def _finding(category, weight, code="rule"):
    return Finding(
        code=code,
        indicator="indikator",
        explanation="penjelasan",
        category=category,
        weight=weight,
        severity="medium",
        module="Test",
    )


def test_multi_channel_thresholds_are_20_and_60():
    assert MEDIUM_THRESHOLD == 20
    assert HIGH_THRESHOLD == 60
    assert assess_risk([_finding("credential", 19)]).level == "Low"
    assert assess_risk([_finding("credential", 20)]).level == "Medium"
    assert assess_risk([_finding("credential", 59)]).level == "Medium"
    assert assess_risk([_finding("credential", 60)]).level == "High"


def test_single_indicator_cannot_reach_high():
    assessment = assess_risk([_finding("credential", 25)])

    assert assessment.score == 25
    assert assessment.level == "Medium"


def test_same_category_uses_highest_weight_not_sum():
    assessment = assess_risk(
        [
            _finding("payment", 14, "payment.one"),
            _finding("payment", 25, "payment.two"),
        ]
    )

    assert assessment.score == 25
    assert len(assessment.category_scores) == 1


def test_different_categories_add_up():
    assessment = assess_risk(
        [_finding("credential", 25), _finding("payment", 14)]
    )

    assert assessment.score == 39
    assert assessment.level == "Medium"


def test_diversity_bonus_requires_multiple_strong_categories():
    three = assess_risk(
        [
            _finding("credential", 10),
            _finding("payment", 10),
            _finding("urgency", 10),
        ]
    )
    assert three.score == 35  # 30 + 5

    seven = assess_risk(
        [_finding(category, 10) for category in (
            "credential",
            "payment",
            "urgency",
            "threat",
            "brand_impersonation",
            "domain",
            "link",
        )]
    )
    assert seven.score == 80  # 70 + 10


def test_score_is_clamped_to_100():
    assessment = assess_risk(
        [
            _finding("credential", 25),
            _finding("payment", 25),
            _finding("urgency", 25),
            _finding("threat", 25),
            _finding("brand_impersonation", 25),
            _finding("domain", 25),
        ]
    )

    assert assessment.score == 100
    assert assessment.level == "High"


def test_zero_weight_findings_do_not_affect_score():
    assessment = assess_risk([_finding("link", 0)])

    assert assessment.score == 0
    assert assessment.level == "Low"
    assert assessment.category_scores == []
