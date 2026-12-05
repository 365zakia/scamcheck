"""Message analysis for SMS, WhatsApp, and chat content.

The module adds message-specific structural signals (account numbers, phone
numbers, call-to-action links, formatting) on top of the shared keyword,
social-engineering, and Indonesian-pattern modules.
"""

from __future__ import annotations

import re

from .brands import brands_in_text
from .models import Finding
from .text_utils import extract_urls, normalize_text, term_positions


MODULE = "Message Analysis"

_PHONE_RE = re.compile(r"(?<![\d+])(?:\+62|62|0)8\d{7,12}(?!\d)")

_ACCOUNT_RE = re.compile(r"(?<!\d)(?:\d[\s-]?){9,15}\d(?!\d)")

_EXCLAMATION_RE = re.compile(r"[!?]{3,}")

_PAYMENT_TERMS = (
    "transfer",
    "bayar",
    "setor",
    "kirim uang",
    "top up",
    "deposit",
    "biaya",
    "ongkir",
)

_CONTACT_TERMS = (
    "hubungi",
    "wa",
    "whatsapp",
    "telegram",
    "chat",
    "call",
    "telepon",
    "balas",
    "dm",
    "admin",
)

_ACTION_TERMS = (
    "klik",
    "buka",
    "login",
    "masuk",
    "verifikasi",
    "transfer",
    "bayar",
    "klaim",
    "unduh",
    "download",
    "daftar",
    "konfirmasi",
    "hubungi",
)

_SENDER_CLAIM_CONTEXT = (
    "otp",
    "pin",
    "password",
    "kode verifikasi",
    "verifikasi",
    "blokir",
    "diblokir",
    "transfer",
    "bayar",
    "hadiah",
    "menang",
    "paket",
    "denda",
    "bansos",
)

_CONTACT_LINK_RE = re.compile(
    r"(?:wa\.me|api\.whatsapp\.com|t\.me|telegram\.me)/", re.IGNORECASE
)


def _finding(
    code: str,
    indicator: str,
    explanation: str,
    category: str,
    weight: int,
    severity: str,
    evidence: str = "",
) -> Finding:
    return Finding(
        code=f"message.{code}",
        indicator=indicator,
        explanation=explanation,
        category=category,
        weight=weight,
        severity=severity,
        module=MODULE,
        evidence=evidence[:120],
    )


def _near(
    normalized: str,
    positions: list[int],
    terms: tuple[str, ...],
    window: int = 120,
) -> list[str]:
    if not positions:
        return []
    matched: list[str] = []
    for term in terms:
        for position in term_positions(normalized, term):
            if any(abs(position - anchor) <= window for anchor in positions):
                matched.append(term)
                break
    return matched


def _account_numbers(text: str) -> list[tuple[str, str, int]]:
    """Return ``(digits, masked, position)`` for account-like numbers.

    Phone numbers are excluded so they are handled by the contact rule instead.
    """

    results: list[tuple[str, str, int]] = []
    for match in _ACCOUNT_RE.finditer(text):
        digits = re.sub(r"\D", "", match.group(0))
        if not 10 <= len(digits) <= 16:
            continue
        if digits.startswith(("08", "62", "0")):
            continue
        masked = "****" + digits[-4:]
        results.append((digits, masked, match.start()))
    return results


def analyze_message(
    text: str, sender: str = "", platform: str = ""
) -> list[Finding]:
    """Return message-specific structural findings.

    ``sender`` and ``platform`` are optional context (SMS/WhatsApp/Telegram).
    They are used only for explainable indicators; a platform name or sender
    alone never raises the score.
    """

    normalized = normalize_text(text)
    if not normalized:
        return []

    findings: list[Finding] = []
    sender_text = normalize_text(sender)
    sender_brands = brands_in_text(sender_text) if sender_text else []
    if sender_brands and any(
        term_positions(normalized, term) for term in _SENDER_CLAIM_CONTEXT
    ):
        brand = sender_brands[0]
        findings.append(
            _finding(
                "sender_impersonation",
                f"Pengirim mengaku {brand.label}",
                (
                    f"Informasi pengirim menyebut {brand.label}, sementara isi "
                    "pesan meminta kredensial, verifikasi, pembayaran, atau data "
                    "hadiah. Verifikasi pengirim melalui aplikasi resmi."
                ),
                "impersonation",
                12,
                "medium",
                f"{brand.label} via {platform or 'pesan'}",
            )
        )

    if _CONTACT_LINK_RE.search(text):
        findings.append(
            _finding(
                "direct_contact_link",
                "Tautan kontak langsung",
                (
                    "Pesan memuat tautan yang membuka percakapan pribadi "
                    "(WhatsApp/Telegram). Penipu sering memindahkan korban dari "
                    "kanal resmi ke chat pribadi."
                ),
                "contact",
                6,
                "low",
                platform or "tautan kontak",
            )
        )

    phone_positions = [match.start() for match in _PHONE_RE.finditer(normalized)]
    account_numbers = _account_numbers(normalized)
    account_positions = [position for _, _, position in account_numbers]
    urls = extract_urls(text, limit=3)

    if account_numbers and _near(normalized, account_positions, _PAYMENT_TERMS):
        findings.append(
            _finding(
                "account_number",
                "Pesan memuat nomor rekening dan permintaan pembayaran",
                (
                    "Pesan menyertakan nomor rekening yang berdekatan dengan "
                    "permintaan transfer/pembayaran. Pastikan tujuan pembayaran "
                    "melalui kanal resmi; nomor rekening ditampilkan sebagian."
                ),
                "payment",
                14,
                "medium",
                ", ".join(masked for _, masked, _ in account_numbers[:3]),
            )
        )

    if phone_positions and _near(normalized, phone_positions, _CONTACT_TERMS):
        findings.append(
            _finding(
                "phone_contact",
                "Pesan mengarahkan ke nomor kontak",
                (
                    "Pesan meminta menghubungi nomor telepon/chat tertentu. "
                    "Verifikasi nomor melalui situs atau aplikasi resmi, bukan "
                    "dari pesan yang tidak diminta."
                ),
                "contact",
                8,
                "low",
                "nomor disembunyikan",
            )
        )

    if urls and any(term_positions(normalized, term) for term in _ACTION_TERMS):
        findings.append(
            _finding(
                "call_to_action_link",
                "Tautan disertai ajakan bertindak",
                (
                    "Pesan berisi tautan sekaligus mendorong tindakan seperti "
                    "klik, login, verifikasi, atau pembayaran. Periksa domain "
                    "tujuan melalui sumber resmi sebelum membuka tautan."
                ),
                "link",
                8,
                "low",
                urls[0][:80],
            )
        )

    letters = [char for char in text if char.isalpha()]
    uppercase = [char for char in letters if char.isupper()]
    uppercase_ratio = len(uppercase) / len(letters) if letters else 0
    if len(letters) >= 25 and uppercase_ratio >= 0.6:
        findings.append(
            _finding(
                "shouting_format",
                "Format pesan terlalu banyak huruf kapital",
                (
                    "Pesan menggunakan huruf kapital berlebihan. Ini bukan "
                    "bukti penipuan, tetapi sering dipakai untuk menekankan "
                    "urgensi secara berlebihan."
                ),
                "format",
                3,
                "low",
                f"{uppercase_ratio:.0%} huruf kapital",
            )
        )
    elif _EXCLAMATION_RE.search(text):
        findings.append(
            _finding(
                "punctuation_pressure",
                "Tanda baca berlebihan",
                (
                    "Pesan memakai tanda seru/tanya berulang. Ini bukan bukti "
                    "penipuan, tetapi dapat menandakan gaya pesan yang menekan "
                    "atau sensational."
                ),
                "format",
                3,
                "low",
            )
        )

    return findings
