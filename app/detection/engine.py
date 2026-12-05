"""Detection engine orchestration.

Two complementary static engines share this module; no network requests, DNS
resolution, URL fetches, attachment downloads, or internal-address contact are
performed by any module in this package.

* HEAD :func:`analyze` -- multi-channel ``url``/``email``/``message`` analysis
  returning a template-ready result dictionary built on
  :class:`~app.detection.models.Finding` and
  :func:`~app.detection.risk_scoring.assess_risk`. Delegates scoring to
  :mod:`app.detection.risk_scoring`.
* incoming :func:`analyze_url` -- static URL analysis returning a scored result
  dictionary built on :mod:`app.detection.checks` and
  :func:`app.detection.scoring.apply_scoring`. Raises
  :class:`~app.detection.url_parser.UrlValidationError` for unsupported input.

Scoring is intentionally not duplicated: :func:`assess_risk` (HEAD) and
:func:`apply_scoring` (incoming) are distinct and are not interchanged.
"""

from __future__ import annotations

import re
from datetime import datetime
from uuid import uuid4

from .checks import (
    brand_impersonation,
    domain_similarity,
    ip_address,
    misleading_structure,
    subdomains,
    suspicious_chars,
    suspicious_keywords,
    url_length,
    url_syntax,
)
from .email_analysis import analyze_email
from .embedded_urls import analyze_embedded_urls
from .indonesian_patterns import analyze_indonesian_patterns
from .message_analysis import analyze_message
from .models import Finding
from .risk_scoring import assess_risk
from .scoring import apply_scoring
from .social_engineering import analyze_social_engineering
from .suspicious_keywords import analyze_keywords
from .text_utils import sanitize_text
from .url_analysis import analyze_url as analyze_url_findings
from .url_parser import MAX_URL_LENGTH, ParsedUrl, UrlValidationError, parse_url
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


# ---------------------------------------------------------------------------
# HEAD multi-channel engine
# ---------------------------------------------------------------------------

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


_USERINFO_RE = re.compile(r"(?<=://)([^/@\s]+)@")


def _safe_display_content(text: str) -> str:
    """Return ``text`` with any URL userinfo (credentials) removed for display.

    Analysis itself runs on the original string; this only sanitises the
    rendered/output ``content`` field so passwords or tokens in a URL are never
    echoed back to the page or API consumers. This complements the redaction
    applied before persisting scan history.
    """
    if not text:
        return text
    return _USERINFO_RE.sub("", text)


def analyze(
    scan_type: str,
    content: str,
    *,
    sender: str = "",
    platform: str = "",
) -> dict:
    """Analyze scanner input and return a template-ready result dictionary.

    ``sender`` and ``platform`` are optional message context. Email structured
    fields are composed into the content by
    :func:`app.detection.email_analysis.build_email_content` before this call.
    """

    validation = validate_scan_input(scan_type, content)
    sender = sanitize_text(sender, 200)
    platform = sanitize_text(platform, 40)
    findings: list[Finding] = []

    if validation.valid:
        text = validation.content
        if validation.scan_type == "url":
            findings.extend(analyze_url_findings(text))
        elif validation.scan_type == "email":
            findings.extend(analyze_email(text))
            findings.extend(analyze_keywords(text))
            findings.extend(analyze_social_engineering(text))
            findings.extend(analyze_indonesian_patterns(text))
            findings.extend(analyze_embedded_urls(text, limit=5))
        else:
            findings.extend(analyze_message(text, sender=sender, platform=platform))
            findings.extend(analyze_keywords(text))
            findings.extend(analyze_social_engineering(text))
            findings.extend(analyze_indonesian_patterns(text))
            findings.extend(analyze_embedded_urls(text, limit=5))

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
        "content": _safe_display_content(validation.content),
        "sender": sender,
        "platform": platform,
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


# ---------------------------------------------------------------------------
# incoming static URL engine
# ---------------------------------------------------------------------------

CHECK_MODULES = (
    url_syntax,
    ip_address,
    suspicious_chars,
    suspicious_keywords,
    subdomains,
    url_length,
    misleading_structure,
    domain_similarity,
    brand_impersonation,
)


def analyze_url(raw: str) -> dict:
    """Run every static URL check and return the scored result.

    Raises :class:`UrlValidationError` for input that is not a supported URL.
    No network request is made at any point.
    """

    parsed = parse_url(raw)
    findings = []
    checks = []

    for module in CHECK_MODULES:
        module_findings = module.run(parsed)
        findings.extend(module_findings)
        checks.append(
            {
                "key": module.__name__.rsplit(".", 1)[-1],
                "name": module.NAME,
                "status": "detected" if module_findings else "clear",
                "count": len(module_findings),
            }
        )

    scored = apply_scoring(findings)

    return {
        "parsed": parsed,
        "findings": findings,
        "checks": checks,
        "scored": scored,
    }


__all__ = [
    # HEAD
    "ENGINE_NAME",
    "ENGINE_VERSION",
    "DISCLAIMER",
    "TYPE_LABELS",
    "LEVEL_LABELS",
    "SEVERITY_RANK",
    "analyze",
    # incoming
    "MAX_URL_LENGTH",
    "ParsedUrl",
    "UrlValidationError",
    "CHECK_MODULES",
    "analyze_url",
    "apply_scoring",
    "parse_url",
]
