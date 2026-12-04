"""URL detection rules.

Each module exposes a ``NAME`` and a ``run(parsed_url)`` function that returns
zero or more :class:`~app.detection.models.Finding` objects. Rules are
independent and never perform network requests.
"""

from . import (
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

__all__ = [
    "url_syntax",
    "ip_address",
    "suspicious_chars",
    "suspicious_keywords",
    "subdomains",
    "url_length",
    "misleading_structure",
    "domain_similarity",
    "brand_impersonation",
]
