"""Redaction helpers for data that is written to the scan history database.

Scan history only needs enough context to explain a past result. Raw secrets must
never be persisted, so this module removes credentials, OTP/PIN values, tokens,
and masks account/phone numbers and email local parts before storage.
"""

from __future__ import annotations

import re


REDACTED = "[DISENSOR]"

_URL_USERINFO_RE = re.compile(
    r"(?i)\b(https?://)([^/\s:@]+):([^/\s@]+)@"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+([A-Za-z0-9._\-]{8,})")
_SECRET_VALUE_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|kata\s+sandi|sandi|token|access\s+token|"
    r"api\s*key|secret)\b(\s*(?:[:=]|adalah|is)\s*)([\"']?)([^\s,;]+)"
)
_OTP_VALUE_RE = re.compile(
    r"(?i)\b(otp|kode\s+otp|kode\s+verifikasi|verification\s+code)\b"
    r"(\s*(?:[:=]|adalah|is)?\s*)(\d{3,8})\b"
)
_PIN_VALUE_RE = re.compile(r"(?i)\b(pin)\b(\s*(?:[:=]|adalah|is)?\s*)(\d{3,8})\b")
_KODE_VALUE_RE = re.compile(
    r"(?i)\b(kode)\b(\s*(?:[:=]|adalah|is)\s*)(\d{3,8})\b"
)
_EMAIL_RE = re.compile(r"([\w.+-])[\w.+-]*@([\w.-]+\.[A-Za-z]{2,})")
_PHONE_RE = re.compile(r"(?<![\d+])(?:\+62|62|0)8\d{7,12}(?!\d)")
_ACCOUNT_RE = re.compile(r"(?<!\d)(?:\d[\s-]?){9,15}\d(?!\d)")


def _mask_last_four(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    return "****" + digits[-4:] if len(digits) >= 4 else REDACTED


def _mask_phone(match: re.Match[str]) -> str:
    return _mask_last_four(match.group(0))


def _mask_account(match: re.Match[str]) -> str:
    return _mask_last_four(match.group(0))


def _mask_email(match: re.Match[str]) -> str:
    return f"{match.group(1)}***@{match.group(2)}"


def redact_sensitive(value: object) -> str:
    """Return ``value`` as text with sensitive values removed or masked."""

    text = "" if value is None else str(value)
    if not text:
        return ""

    text = _URL_USERINFO_RE.sub(rf"\1{REDACTED}:{REDACTED}@", text)
    text = _BEARER_RE.sub(rf"\1 {REDACTED}", text)
    text = _SECRET_VALUE_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text
    )
    text = _OTP_VALUE_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text
    )
    text = _PIN_VALUE_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text
    )
    text = _KODE_VALUE_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text
    )
    text = _EMAIL_RE.sub(_mask_email, text)
    text = _PHONE_RE.sub(_mask_phone, text)
    text = _ACCOUNT_RE.sub(_mask_account, text)
    return text
