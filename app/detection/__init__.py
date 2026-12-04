"""ScamCheck modular detection engine.

Public entry point::

    from app.detection import analyze
    result = analyze("url", "https://example.com")

The engine is rule-based and performs static analysis only. It never opens a
URL, resolves DNS, downloads an attachment, or contacts internal addresses.
"""

from __future__ import annotations

from .email_analysis import analyze_email
from .engine import ENGINE_NAME, ENGINE_VERSION, analyze
from .indonesian_patterns import analyze_indonesian_patterns
from .message_analysis import analyze_message
from .models import Finding, RiskAssessment
from .risk_scoring import assess_risk
from .social_engineering import analyze_social_engineering
from .suspicious_keywords import analyze_keywords
from .url_analysis import analyze_url
from .validators import validate_scan_input

__all__ = [
    "ENGINE_NAME",
    "ENGINE_VERSION",
    "Finding",
    "RiskAssessment",
    "analyze",
    "analyze_email",
    "analyze_indonesian_patterns",
    "analyze_keywords",
    "analyze_message",
    "analyze_social_engineering",
    "analyze_url",
    "assess_risk",
    "validate_scan_input",
]
