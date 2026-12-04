"""Tests for risk score classification and group caps."""

from app.detection.models import Finding
from app.detection.scoring import apply_scoring, classify_score, severity_for_weight


def _finding(key, group, weight):
    return Finding(
        key=key,
        name=key,
        group=group,
        weight=weight,
        severity=severity_for_weight(weight),
        evidence="evidence",
        explanation="explanation",
    )


def test_score_boundaries():
    assert classify_score(0) == ("Low", "low", "Rendah")
    assert classify_score(29) == ("Low", "low", "Rendah")
    assert classify_score(30) == ("Medium", "medium", "Sedang")
    assert classify_score(59) == ("Medium", "medium", "Sedang")
    assert classify_score(60) == ("High", "high", "Tinggi")
    assert classify_score(100) == ("High", "high", "Tinggi")


def test_classify_score_clamps_out_of_range_values():
    assert classify_score(-10) == ("Low", "low", "Rendah")
    assert classify_score(150) == ("High", "high", "Tinggi")


def test_group_cap_prevents_related_domain_indicators_from_double_counting():
    findings = [
        _finding("brand", "domain", 30),
        _finding("similarity", "domain", 15),
    ]

    scored = apply_scoring(findings)

    assert scored["score"] == 30
    assert scored["indicators"][0]["contribution"] == 30
    assert scored["indicators"][1]["contribution"] == 0
    assert scored["indicators"][1]["capped"] is True


def test_group_caps_keep_total_at_or_below_100():
    findings = [
        _finding("syntax", "syntax", 6),
        _finding("network", "network", 24),
        _finding("lexical", "lexical", 16),
        _finding("structure", "structure", 24),
        _finding("brand", "domain", 30),
        _finding("extra", "domain", 999),
    ]

    scored = apply_scoring(findings)

    assert scored["score"] == 100
    assert sum(item["contribution"] for item in scored["indicators"]) == 100


def test_empty_findings_produce_zero_low_score():
    scored = apply_scoring([])

    assert scored["score"] == 0
    assert scored["level"] == "Low"
    assert scored["indicators"] == []


def test_severity_mapping():
    assert severity_for_weight(0) == "Info"
    assert severity_for_weight(4) == "Low"
    assert severity_for_weight(10) == "Medium"
    assert severity_for_weight(20) == "High"
    assert severity_for_weight(30) == "High"
