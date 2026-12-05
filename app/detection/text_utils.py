"""Text normalization and matching helpers for rule-based detection.

The helpers here are deliberately dependency-free and side-effect free. They do
not perform network requests, DNS lookups, or any form of content fetching.
"""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache


MAX_CONTENT_LENGTH = 5000
# Keep in sync with url_parser.MAX_URL_LENGTH (single URL length policy).
MAX_URL_LENGTH = 2048

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE_RE = re.compile(r"\s+")
_ZERO_WIDTH = ("\u200b", "\u200c", "\u200d", "\ufeff")
_NEGATIONS = (
    "jangan",
    "tidak",
    "bukan",
    "hindari",
    "waspada",
    "never",
    "do not",
    "don't",
    "tanpa perlu",
    "tidak perlu",
)
_HTTP_URL_RE = re.compile(r"https?://[^\s<>'\"]+", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(
    r"(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,24})(?::\d{1,5})?(?:/[^\s<>'\"]*)?",
    re.IGNORECASE,
)
_FILE_EXTENSIONS = {
    "7z", "apk", "bat", "cmd", "csv", "doc", "docx", "exe", "gif", "jpeg",
    "jpg", "js", "msi", "pdf", "png", "ppt", "pptx", "rar", "scr", "svg",
    "txt", "webp", "xls", "xlsx", "zip",
}
_TRAILING_PUNCTUATION = ".,;:!?)]}>'\""
_WARNING_PHRASES = (
    "jangan bagikan",
    "jangan berikan",
    "jangan beritahu",
    "jangan pernah bagikan",
    "jangan pernah berikan",
    "jangan pernah beritahu",
    "do not share",
    "never share",
    "jangan sampai bocor",
)


@lru_cache(maxsize=None)
def _term_pattern(term: str) -> re.Pattern[str]:
    escaped = re.escape(term)
    if term and term[0].isalnum():
        escaped = r"(?<![a-z0-9])" + escaped
    if term and term[-1].isalnum():
        escaped = escaped + r"(?![a-z0-9])"
    return re.compile(escaped, re.IGNORECASE)


def sanitize_text(value: object, max_length: int = MAX_CONTENT_LENGTH) -> str:
    """Return a safe, bounded string for analysis and display.

    Control characters and NUL bytes are removed. The returned string is *not*
    HTML-escaped because templates already escape by default; escaping here
    would double-encode user content.
    """

    if not isinstance(value, str):
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", value).strip()
    return cleaned[:max_length]


def normalize_text(value: str) -> str:
    """Normalize text for case-insensitive matching."""

    text = unicodedata.normalize("NFKC", value or "")
    for marker in _ZERO_WIDTH:
        text = text.replace(marker, "")
    text = text.lower()
    text = _WHITESPACE_RE.sub(" ", text)
    return text.strip()


def term_positions(normalized_text: str, term: str) -> list[int]:
    """Return all start positions of ``term`` in already-normalized text."""

    if not normalized_text or not term:
        return []
    return [match.start() for match in _term_pattern(term).finditer(normalized_text)]


def contains_any(
    normalized_text: str, terms: tuple[str, ...] | list[str]
) -> list[str]:
    """Return the subset of terms present in the normalized text."""

    return [term for term in terms if term_positions(normalized_text, term)]


def non_negated_positions(
    normalized_text: str, term: str, window: int = 45
) -> list[int]:
    """Return term positions that are not preceded by a warning/negation phrase."""

    positions: list[int] = []
    for position in term_positions(normalized_text, term):
        prefix = normalized_text[max(0, position - window):position]
        if any(negation in prefix for negation in _NEGATIONS):
            continue
        positions.append(position)
    return positions


def context_near(
    normalized_text: str,
    trigger_terms: tuple[str, ...] | list[str],
    context_terms: tuple[str, ...] | list[str],
    window: int = 140,
) -> list[str]:
    """Return context terms that occur near at least one trigger term.

    This is the core of the "do not rely on a single keyword" rule: most
    keyword rules only fire when a trigger and a contextual action appear close
    together in the same text.
    """

    trigger_positions: list[int] = []
    for term in trigger_terms:
        trigger_positions.extend(term_positions(normalized_text, term))
    if not trigger_positions:
        return []

    matched: list[str] = []
    for term in context_terms:
        for position in term_positions(normalized_text, term):
            if any(abs(position - trigger) <= window for trigger in trigger_positions):
                matched.append(term)
                break
    return matched


def has_negation_near(normalized_text: str, position: int, window: int = 45) -> bool:
    prefix = normalized_text[max(0, position - window):position]
    return any(negation in prefix for negation in _NEGATIONS)


def has_warning_after(normalized_text: str, position: int, window: int = 100) -> bool:
    """Return True when a warning follows ``position``.

    Legitimate OTP/PIN notifications often say "kode OTP 123456, jangan
    bagikan". The warning comes *after* the sensitive term, so the prefix-only
    negation check cannot see it.
    """

    suffix = normalized_text[position:position + window]
    return any(phrase in suffix for phrase in _WARNING_PHRASES)


def safe_evidence(
    terms: tuple[str, ...] | list[str], max_length: int = 90
) -> str:
    """Build a short evidence summary from matched terms only."""

    unique: list[str] = []
    for term in terms:
        if term and term not in unique:
            unique.append(term)
    if not unique:
        return ""
    evidence = ", ".join(unique)
    return evidence[:max_length]


def extract_urls(text: str, limit: int = 5) -> list[str]:
    """Extract URLs and bare domains from text without visiting them.

    Bare domains are included because SMS/chat scam messages frequently omit
    the scheme. File-name-like matches (for example ``laporan.pdf``) are
    ignored so they are not mistaken for domains.
    """

    if not text:
        return []

    found: list[tuple[int, int, str]] = []
    http_spans: list[tuple[int, int]] = []

    for match in _HTTP_URL_RE.finditer(text):
        candidate = match.group(0).rstrip(_TRAILING_PUNCTUATION)
        if not candidate:
            continue
        found.append((match.start(), match.end(), candidate))
        http_spans.append((match.start(), match.end()))

    for match in _BARE_DOMAIN_RE.finditer(text):
        if any(start <= match.start() < end for start, end in http_spans):
            continue
        candidate = match.group(0).rstrip(_TRAILING_PUNCTUATION)
        if not candidate:
            continue
        host = candidate.split("/", 1)[0].split(":", 1)[0].lower()
        last_label = host.rsplit(".", 1)[-1]
        if last_label in _FILE_EXTENSIONS:
            continue
        found.append((match.start(), match.end(), candidate))

    found.sort(key=lambda item: item[0])

    unique: list[str] = []
    seen: set[str] = set()
    for _, _, candidate in found:
        key = candidate.lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(candidate)
        if len(unique) >= limit:
            break
    return unique
