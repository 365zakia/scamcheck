"""Input validation and sanitization for the detection engine."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .text_utils import MAX_CONTENT_LENGTH, MAX_URL_LENGTH, sanitize_text


ALLOWED_SCAN_TYPES = ("url", "email", "message")

_EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")


@dataclass
class ValidationResult:
    scan_type: str
    content: str
    valid: bool
    errors: list[str]
    warnings: list[str]


def normalize_scan_type(value: object) -> tuple[str, list[str]]:
    """Return a supported scan type and any warning about coercion."""

    scan_type = str(value or "url").strip().lower()
    if scan_type in ALLOWED_SCAN_TYPES:
        return scan_type, []
    return "url", [
        f"Jenis pemindaian '{scan_type or '-'}' tidak dikenal; menggunakan analisis URL."
    ]


def validate_scan_input(scan_type: object, content: object) -> ValidationResult:
    """Validate and sanitize scanner input.

    Validation is intentionally non-destructive: content is bounded and
    control characters are removed, but the original meaning is preserved for
    analysis. All templates escape output by default.
    """

    normalized_type, warnings = normalize_scan_type(scan_type)
    errors: list[str] = []

    raw = content if isinstance(content, str) else ""
    max_length = MAX_URL_LENGTH if normalized_type == "url" else MAX_CONTENT_LENGTH
    cleaned = sanitize_text(raw, max_length)
    if len(raw.strip()) > len(cleaned):
        warnings.append(
            f"Input dipotong menjadi {max_length} karakter untuk keamanan dan performa."
        )

    if normalized_type == "url" and cleaned:
        first_token = cleaned.split()[0]
        if first_token != cleaned:
            warnings.append("URL berisi spasi; hanya token pertama yang dianalisis.")
        cleaned = first_token

    if not cleaned:
        if normalized_type == "url":
            errors.append("URL tidak boleh kosong. Masukkan URL yang ingin dianalisis.")
        else:
            errors.append(
                "Input kosong. Masukkan URL, email, atau pesan yang ingin dianalisis."
            )

    if normalized_type == "email" and cleaned and not _EMAIL_RE.search(cleaned):
        warnings.append(
            "Tidak ditemukan alamat email pada input. Konten tetap dianalisis sebagai teks email."
        )

    return ValidationResult(
        scan_type=normalized_type,
        content=cleaned,
        valid=not errors,
        errors=errors,
        warnings=warnings,
    )
