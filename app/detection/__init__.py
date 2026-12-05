"""ScamCheck modular detection engine.

Two complementary, static, rule-based engines share this package:

* :func:`analyze` (HEAD) -- multi-channel ``url``/``email``/``message``
  analysis returning explainable :class:`Finding` objects and a
  :class:`RiskAssessment`.
* :func:`analyze_url` (incoming) -- static URL analysis returning a scored
  result dictionary built on :mod:`app.detection.checks` and
  :mod:`app.detection.scoring`.

Public entry points::

    from app.detection import analyze
    result = analyze("url", "https://example.com")

    from app.detection import analyze_url
    result = analyze_url("https://example.com")

The engine is rule-based and performs static analysis only. It never opens a
URL, resolves DNS, downloads an attachment, or contacts internal addresses.

Package-level :func:`analyze_url` refers to the static URL engine in
:mod:`app.detection.engine`. The HEAD keyword-scan helper
``app.detection.url_analysis.analyze_url`` (returns ``list[Finding]``) remains
available at its own module path.
"""

from __future__ import annotations

from .email_analysis import analyze_email, build_email_content
from .embedded_urls import analyze_embedded_urls
from .engine import ENGINE_NAME, ENGINE_VERSION, analyze
from .engine import analyze_url
from .indonesian_patterns import analyze_indonesian_patterns
from .message_analysis import analyze_message
from .models import Finding, RiskAssessment
from .risk_scoring import assess_risk
from .scoring import apply_scoring, classify_score
from .social_engineering import analyze_social_engineering
from .suspicious_keywords import analyze_keywords
from .url_parser import MAX_URL_LENGTH, ParsedUrl, UrlValidationError, parse_url
from .validators import validate_scan_input

__all__ = [
    # HEAD multi-channel engine
    "ENGINE_NAME",
    "ENGINE_VERSION",
    "Finding",
    "RiskAssessment",
    "analyze",
    "analyze_email",
    "analyze_embedded_urls",
    "analyze_indonesian_patterns",
    "analyze_keywords",
    "analyze_message",
    "analyze_social_engineering",
    "assess_risk",
    "build_email_content",
    "validate_scan_input",
    # incoming static URL engine
    "MAX_URL_LENGTH",
    "ParsedUrl",
    "UrlValidationError",
    "analyze_url",
    "apply_scoring",
    "classify_score",
    "parse_url",
]
