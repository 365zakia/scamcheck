"""Detection engine orchestration.

The engine chooses analysis modules by input type, deduplicates overlapping
findings, and delegates scoring to :mod:`risk_scoring`.

No module in this package performs network requests, DNS resolution, or URL
fetches. Analysis is static and rule-based.
"""

from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from .email_analysis import analyze_email
from .indonesian_patterns import analyze_indonesian_patterns
from .message_analysis import analyze_message
from .models import Finding
from .risk_scoring import assess_risk
from .social_engineering import analyze_social_engineering
from .suspicious_keywords import analyze_keywords
from .text_utils import extract_urls
from .url_analysis import analyze_url
from .validators import validate_scan_input


ENGINE_NAME = "ScamCheck Rule-Based Detection Engine"

ENGINE_VERSION = "1.0.0"

DISCLAIMER = (
    "Hasil ini bersifat indikatif dan dihasilkan oleh aturan berbasis pola, "
    "bukan kepastian bahwa konten adalah penipuan atau aman. ScamCheck tidak "
    "membuka URL, tidak mengunduh lampiran, dan tidak menghubungi alamat "
    "internal. Verifikasi melalui kanal resmi sebelum mengambil keputusan."
)

TYPE_LABELS = {
    "url": "URL",
    "email": "Email",
    "message": "Pesan",
}

LEVEL_LABELS = {
    "Low": "Rendah",
    "Medium": "Sedang",
    "High": "Tinggi",
}

SEVERITY_RANK = {
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    by_code: dict[str, Finding] = {}
    for finding in findings:
        existing = by_code.get(finding.code)
        if existing is None or finding.weight > existing.weight:
            by_code[finding.code] = finding
    return sorted(
        by_code.values(),
        key=lambda item: (
            -item.weight,
            -SEVERITY_RANK.get(item.severity, 0),
            item.code,
        ),
    )[:20]


def _module_summary(findings: list[Finding]) -> list[dict[str, int | str]]:
    summary: dict[str, dict[str, int | str]] = {}
    for finding in findings:
        entry = summary.setdefault(
            finding.module, {"module": finding.module, "count": 0}
        )
        entry["count"] = int(entry["count"]) + 1
    return sorted(
        summary.values(),
        key=lambda item: (-int(item["count"]), str(item["module"])),
    )


def _result_id() -> str:
    now = datetime.now()
    return (
        f"SC-{now:%Y%m%d-%H%M%S}-"
        f"{uuid4().hex[:6].upper()}"
    )


def analyze(scan_type: str, content: str) -> dict:
    """Analyze scanner input and return a template-ready result dictionary."""

    validation = validate_scan_input(scan_type, content)
    findings: list[Finding] = []

    if validation.valid:
        text = validation.content
        if validation.scan_type == "url":
            findings.extend(analyze_url(text))
        elif validation.scan_type == "email":
            findings.extend(analyze_email(text))
            findings.extend(analyze_keywords(text))
            findings.extend(analyze_social_engineering(text))
            findings.extend(analyze_indonesian_patterns(text))
            for url in extract_urls(text, limit=5):
                findings.extend(analyze_url(url))
        else:
            findings.extend(analyze_message(text))
            findings.extend(analyze_keywords(text))
            findings.extend(analyze_social_engineering(text))
            findings.extend(analyze_indonesian_patterns(text))
            for url in extract_urls(text, limit=5):
                findings.extend(analyze_url(url))

    findings = _dedupe_findings(findings)
    risk = assess_risk(findings)
    invalid_findings = [
        finding for finding in findings if finding.category == "invalid_input"
    ]
    risk_assessed = validation.valid and not invalid_findings

    explanation = risk.explanation
    if not validation.valid:
        explanation = (
            "Input tidak dapat dianalisis. "
            + " ".join(validation.errors)
            + " Tidak ada penilaian risiko yang dibuat."
        )
    elif invalid_findings:
        reasons = list(dict.fromkeys(f.explanation for f in invalid_findings))
        explanation = (
            "Input tidak dapat dianalisis sepenuhnya. "
            + " ".join(reasons)
            + " Tidak ada penilaian risiko yang dibuat dari input ini."
        )

    return {
        "is_sample": False,
        "engine": ENGINE_NAME,
        "engine_version": ENGINE_VERSION,
        "scan_type": validation.scan_type,
        "type_label": TYPE_LABELS.get(
            validation.scan_type, validation.scan_type.upper()
        ),
        "content": validation.content,
        "valid": validation.valid,
        "input_validation": {
            "valid": validation.valid,
            "errors": validation.errors,
            "warnings": validation.warnings,
        },
        "findings": [finding.to_dict() for finding in findings],
        "finding_count": len(findings),
        "module_summary": _module_summary(findings),
        "risk_assessed": risk_assessed,
        "risk_score": risk.score,
        "risk_level": risk.level,
        "risk_label": LEVEL_LABELS[risk.level],
        "risk_class": risk.level.lower(),
        "category_scores": risk.category_scores,
        "explanation": explanation,
        "recommendations": risk.recommendations,
        "disclaimer": DISCLAIMER,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "id": _result_id(),
    }
