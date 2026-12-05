"""Static URL extraction and analysis for embedded links.

Email and message content frequently contains links. This module reuses the
existing :mod:`app.detection.url_parser` for validation/normalisation and the
HEAD :mod:`app.detection.url_analysis` rules for findings. No URL is ever
opened, resolved, or downloaded.

Invalid embedded links are reported as informational findings (weight 0,
category ``link``) so a malformed link inside a message cannot invalidate the
whole scan. Only the primary input may produce a fatal ``invalid_input``
finding.
"""

from __future__ import annotations

import re

from .models import Finding
from .text_utils import extract_urls, safe_evidence
from .url_analysis import analyze_url
from .url_parser import UrlValidationError, parse_url


MODULE = "Embedded URL Analysis"

_USERINFO_RE = re.compile(r"(?<=://)([^/@\s]+)@")


def _safe_candidate(value: str) -> str:
    """Return a display-safe candidate (credentials removed, bounded)."""

    return _USERINFO_RE.sub("", value or "")[:120]


def analyze_embedded_urls(text: str, limit: int = 5) -> list[Finding]:
    """Analyze URLs embedded in ``text`` without visiting them.

    Valid links run through the existing URL analysis rules. Invalid links are
    aggregated into a single informational finding; they never make the parent
    email/message unassessable.
    """

    findings: list[Finding] = []
    invalid: list[str] = []

    for candidate in extract_urls(text, limit=limit):
        try:
            parsed = parse_url(candidate)
        except UrlValidationError:
            invalid.append(_safe_candidate(candidate))
            continue

        for finding in analyze_url(parsed.raw):
            if finding.category == "invalid_input":
                # Embedded-link problems are informational, not fatal.
                findings.append(
                    Finding(
                        code=f"embed.{finding.code}",
                        indicator=finding.indicator,
                        explanation=(
                            f"{finding.explanation} Tautan ini tidak membatalkan "
                            "analisis konten utama."
                        ),
                        category="link",
                        weight=0,
                        severity="info",
                        module=MODULE,
                        evidence=finding.evidence,
                        metadata={"embedded_url": True, "fatal": False},
                    )
                )
            else:
                findings.append(finding)

    if invalid:
        findings.append(
            Finding(
                code="embed.invalid_url",
                indicator="Tautan tidak dapat dianalisis",
                explanation=(
                    "Satu atau lebih tautan pada konten tidak dapat diparse "
                    "sebagai URL HTTP/HTTPS yang valid. Tautan tidak dibuka dan "
                    "tidak membatalkan analisis konten utama."
                ),
                category="link",
                weight=0,
                severity="info",
                module=MODULE,
                evidence=safe_evidence(invalid[:3]),
                metadata={"embedded_url": True, "fatal": False},
            )
        )

    return findings


__all__ = ["MODULE", "analyze_embedded_urls"]
