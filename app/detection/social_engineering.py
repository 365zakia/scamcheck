"""Social-engineering tactic detection.

The rules focus on manipulation patterns (authority, urgency, secrecy, remote
access, and similar) rather than isolated words.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Finding
from .text_utils import (
    has_negation_near,
    normalize_text,
    safe_evidence,
    term_positions,
)


MODULE = "Social Engineering Detection"

_LEGITIMATE_SECRECY_WARNING_RE = re.compile(
    r"jangan\s+(beritahu|bilang|bagikan).{0,60}(otp|pin|password|kata sandi|kode)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SocialRule:
    code: str
    indicator: str
    explanation: str
    category: str
    weight: int
    severity: str
    triggers: tuple[str, ...]
    context: tuple[str, ...] = ()
    window: int = 160
    skip_negated_triggers: bool = False


RULES = (
    SocialRule(code='social.authority_claim', indicator='Klaim otoritas/instansi resmi', explanation='Pesan mengaku berasal dari bank, kepolisian, instansi, atau customer service resmi. Klaim otoritas mudah dipalsukan dan sebaiknya diverifikasi melalui kanal resmi yang diketahui sendiri.', category='impersonation', weight=12, severity='medium', triggers=('kami dari bank', 'kami dari kepolisian', 'kami dari pihak berwenang', 'kami dari djp', 'kami dari bpjs', 'cs resmi', 'customer service resmi', 'admin resmi', 'petugas resmi', 'tim keamanan', 'bagian keamanan'), context=(), window=160, skip_negated_triggers=True),
    SocialRule(code='social.urgency_pressure', indicator='Tekanan waktu/urgensi', explanation='Pesan mendorong tindakan cepat dengan batas waktu atau kata mendesak. Urgensi buatan sering digunakan untuk menghambat verifikasi mandiri oleh korban.', category='urgency', weight=10, severity='medium', triggers=('segera', 'dalam 24 jam', 'hari ini', 'batas waktu', 'kesempatan terakhir', 'jangan sampai', 'buruan', 'mendesak', 'sebelum ditutup'), context=('klik', 'transfer', 'verifikasi', 'bayar', 'kirim', 'hubungi', 'update', 'aktifkan', 'konfirmasi'), window=160, skip_negated_triggers=False),
    SocialRule(code='social.threat_fear', indicator='Ancaman/tekanan rasa takut', explanation='Pesan menggunakan ancaman seperti akun diblokir, denda, atau tindakan hukum untuk mendorong korban segera bertindak. Ancaman dalam pesan tak diminta perlu diverifikasi.', category='threat', weight=14, severity='high', triggers=('akun diblokir', 'diblokir', 'dibekukan', 'ditangguhkan', 'denda', 'tuntutan hukum', 'pidana', 'data bocor', 'akan dihapus', 'suspend', 'dilaporkan polisi'), context=('bayar', 'transfer', 'klik', 'verifikasi', 'segera', 'konfirmasi'), window=160, skip_negated_triggers=True),
    SocialRule(code='social.secrecy', indicator='Permintaan kerahasiaan', explanation='Pesan meminta korban merahasiakan percakapan atau tidak mengonfirmasi ke bank/pihak lain. Permintaan kerahasiaan merupakan taktik manipulasi yang perlu diwaspadai.', category='secrecy', weight=18, severity='high', triggers=('jangan beritahu', 'jangan bilang', 'rahasia', 'hanya antara kita', 'jangan lapor', 'jangan konfirmasi ke bank'), context=('siapa pun', 'siapapun', 'bank', 'polisi', 'keluarga', 'pihak lain', 'petugas', 'teman'), window=160, skip_negated_triggers=False),
    SocialRule(code='social.too_good', indicator='Janji terlalu bagus untuk benar', explanation='Pesan menjanjikan keuntungan pasti, tanpa risiko, atau cepat kaya. Janji hasil yang dijamin dalam investasi/keuangan merupakan indikator risiko tinggi.', category='too_good', weight=12, severity='medium', triggers=('dijamin untung', 'pasti untung', 'tanpa risiko', 'cepat kaya', 'untung besar', 'gratis tanpa syarat', 'profit pasti'), context=('investasi', 'trading', 'crypto', 'modal', 'dana', 'uang', 'profit', 'keuntungan', 'deposit'), window=160, skip_negated_triggers=False),
    SocialRule(code='social.scarcity', indicator='Kelangkaan buatan', explanation='Pesan menekankan kuota terbatas atau waktu pendaftaran yang hampir habis. Taktik kelangkaan dipakai untuk menekan keputusan tanpa verifikasi.', category='scarcity', weight=8, severity='low', triggers=('kuota terbatas', 'hanya tersisa', 'hanya 10 orang', 'pendaftaran ditutup', 'terbatas hari ini', 'slot terbatas'), context=(), window=160, skip_negated_triggers=False),
    SocialRule(code='social.remote_access', indicator='Permintaan akses jarak jauh', explanation='Pesan meminta pemasangan aplikasi remote access atau berbagi layar. Akses jarak jauh dapat memberi pelaku kendali atas perangkat dan transaksi korban.', category='remote_access', weight=22, severity='high', triggers=('anydesk', 'teamviewer', 'quicksupport', 'install aplikasi', 'unduh aplikasi', 'aktifkan remote', 'akses jarak jauh', 'sharing screen', 'kendali jarak jauh'), context=('bank', 'akun', 'bantu', 'verifikasi', 'transaksi', 'cs', 'petugas', 'klik'), window=160, skip_negated_triggers=True),
    SocialRule(code='social.channel_manipulation', indicator='Pengalihan kanal komunikasi', explanation='Pesan meminta komunikasi melalui kanal pribadi atau menghindari aplikasi resmi. Pengalihan kanal mengurangi jejak dan pengawasan pihak resmi.', category='contact', weight=10, severity='medium', triggers=('jangan lewat aplikasi resmi', 'jangan pakai aplikasi', 'hubungi nomor pribadi', 'chat pribadi', 'whatsapp pribadi', 'lanjut di telegram'), context=(), window=160, skip_negated_triggers=False),
    SocialRule(code='social.payment_channel', indicator='Instruksi pembayaran tidak lazim', explanation='Pesan mengarahkan pembayaran ke rekening pribadi atau meminta menghindari kanal resmi. Pembayaran resmi umumnya melalui rekening/kanal perusahaan yang dapat diverifikasi.', category='payment', weight=14, severity='high', triggers=('transfer ke rekening pribadi', 'kirim ke rekening saya', 'jangan lewat teller', 'jangan lewat aplikasi', 'bayar ke rekening pribadi'), context=(), window=160, skip_negated_triggers=False),
)


def _trigger_positions(
    normalized: str, terms: tuple[str, ...], skip_negated: bool
) -> list[tuple[str, int]]:
    positions: list[tuple[str, int]] = []
    for term in terms:
        for position in term_positions(normalized, term):
            if skip_negated and has_negation_near(normalized, position):
                continue
            positions.append((term, position))
    return positions


def _context_matches(
    normalized: str,
    trigger_positions: list[tuple[str, int]],
    context: tuple[str, ...],
    window: int,
) -> list[str]:
    if not context or not trigger_positions:
        return []
    matched: list[str] = []
    for term in context:
        for position in term_positions(normalized, term):
            if any(
                abs(position - trigger) <= window
                for _, trigger in trigger_positions
            ):
                matched.append(term)
                break
    return matched


def analyze_social_engineering(text: str) -> list[Finding]:
    """Detect social engineering tactics in ``text``."""

    normalized = normalize_text(text)
    if not normalized:
        return []

    # "Jangan bagikan kode OTP" is a legitimate warning, not a secrecy tactic.
    secrecy_is_warning = bool(_LEGITIMATE_SECRECY_WARNING_RE.search(normalized))

    findings: list[Finding] = []
    for rule in RULES:
        if rule.code == "social.secrecy" and secrecy_is_warning:
            continue
        trigger_positions = _trigger_positions(
            normalized, rule.triggers, rule.skip_negated_triggers
        )
        if not trigger_positions:
            continue
        context_matches = _context_matches(
            normalized, trigger_positions, rule.context, rule.window
        )
        if rule.context and not context_matches:
            continue
        triggers = [term for term, _ in trigger_positions]
        findings.append(
            Finding(
                code=rule.code,
                indicator=rule.indicator.strip(),
                explanation=rule.explanation,
                category=rule.category,
                weight=rule.weight,
                severity=rule.severity,
                module=MODULE,
                evidence=safe_evidence(triggers + context_matches[:2]),
            )
        )
    return findings
