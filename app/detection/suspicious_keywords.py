"""Contextual suspicious keyword rules.

A keyword only contributes a finding when it appears near a matching context
term, so a single word in a benign message does not raise the risk by itself.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import Finding
from .text_utils import (
    has_negation_near,
    normalize_text,
    safe_evidence,
    term_positions,
)


MODULE = "Suspicious Keyword Detection"


@dataclass(frozen=True)
class KeywordRule:
    code: str
    indicator: str
    explanation: str
    category: str
    weight: int
    severity: str
    triggers: tuple[str, ...]
    context: tuple[str, ...]
    window: int = 160
    skip_negated_triggers: bool = False
    skip_negated_context: bool = False


RULES = (
    KeywordRule(code='keyword.credential_request', indicator='Permintaan kode/kredensial sensitif', explanation='Teks menggabungkan istilah kredensial (OTP, PIN, password, atau kode verifikasi) dengan permintaan untuk mengirim, memasukkan, atau membagikannya. Bank dan layanan resmi umumnya tidak meminta kredensial melalui pesan atau tautan.', category='credential', weight=25, severity='high', triggers=('otp', 'kode otp', 'kode verifikasi', 'pin', 'password', 'kata sandi', 'cvv', 'kode rahasia', 'token'), context=('kirim', 'kirimkan', 'berikan', 'masukkan', 'balas', 'bagikan', 'sebutkan', 'konfirmasi', 'verifikasi', 'input', 'ketik', 'infokan', 'share'), window=160, skip_negated_triggers=True, skip_negated_context=True),
    KeywordRule(code='keyword.account_threat', indicator='Ancaman terhadap akun/rekening', explanation='Pesan menyebut akun, rekening, atau kartu yang diblokir, dibekukan, atau bermasalah. Tekanan seperti ini sering dipakai untuk mendorong korban bertindak terburu-buru.', category='threat', weight=16, severity='high', triggers=('akun', 'rekening', 'kartu', 'layanan', 'm-banking', 'mobile banking'), context=('diblokir', 'dibekukan', 'ditangguhkan', 'disuspend', 'bermasalah', 'terindikasi', 'akan dihapus', 'dinonaktifkan', 'dibatasi'), window=160, skip_negated_triggers=False, skip_negated_context=True),
    KeywordRule(code='keyword.payment_request', indicator='Permintaan pembayaran/transfer', explanation='Terdapat permintaan transfer, pembayaran, atau biaya yang diarahkan ke rekening, virtual account, atau e-wallet tertentu. Pembayaran mendadak ke tujuan yang belum diverifikasi perlu diwaspadai.', category='payment', weight=14, severity='medium', triggers=('transfer', 'bayar', 'setor', 'kirim uang', 'top up', 'deposit', 'biaya admin', 'biaya pendaftaran', 'ongkir', 'biaya layanan'), context=('rekening', 'nomor rekening', 'virtual account', 'e-wallet', 'ewallet', 'dana', 'ovo', 'gopay', 'shopeepay', 'qris', 'kode pembayaran', 'segera', 'konfirmasi', 'link', 'tautan'), window=160, skip_negated_triggers=True, skip_negated_context=False),
    KeywordRule(code='keyword.prize_claim', indicator='Klaim hadiah/undian', explanation='Teks menggabungkan klaim menang/hadiah dengan ajakan mengklaim, mendaftar, membayar biaya, atau mengisi data. Hadiah tak diminta yang meminta tindakan atau biaya merupakan pola umum penipuan.', category='prize', weight=12, severity='medium', triggers=('menang', 'hadiah', 'bonus', 'undian', 'pemenang', 'saldo gratis', 'cashback', 'grand prize'), context=('klaim', 'ambil', 'verifikasi', 'daftar', 'klik', 'transfer', 'biaya', 'pajak hadiah', 'isi data', 'hubungi'), window=160, skip_negated_triggers=True, skip_negated_context=True),
    KeywordRule(code='keyword.job_offer', indicator='Tawaran kerja dengan permintaan mencurigakan', explanation='Tawaran lowongan/rekrutmen disertai permintaan biaya, deposit, transfer, atau komunikasi melalui kanal pribadi. Rekrutmen resmi umumnya tidak memungut biaya.', category='job', weight=12, severity='medium', triggers=('lowongan', 'loker', 'rekrutmen', 'interview', 'magang', 'kerja sampingan'), context=('biaya', 'admin', 'deposit', 'transfer', 'bayar', 'whatsapp', 'telegram', 'gaji', 'tanpa interview', 'cepat'), window=160, skip_negated_triggers=False, skip_negated_context=True),
    KeywordRule(code='keyword.delivery_issue', indicator='Masalah pengiriman paket', explanation='Pesan menyebut paket, resi, atau kurir yang tertahan/gagal dan mendorong pembayaran, klik tautan, atau konfirmasi data. Pola ini sering dipakai untuk mencuri data atau pembayaran.', category='delivery', weight=12, severity='medium', triggers=('paket', 'parcel', 'resi', 'kurir', 'ekspedisi', 'pengiriman'), context=('tertahan', 'gagal', 'biaya', 'bayar', 'klik', 'lacak', 'alamat', 'dikirim ulang', 'retur', 'ongkir'), window=160, skip_negated_triggers=False, skip_negated_context=True),
    KeywordRule(code='keyword.investment_promise', indicator='Janji keuntungan investasi', explanation='Konten menggabungkan topik investasi/trading dengan janji pasti untung, tanpa risiko, atau keuntungan cepat. Klaim hasil investasi yang dijamin merupakan indikator risiko yang perlu diverifikasi.', category='investment', weight=15, severity='medium', triggers=('investasi', 'trading', 'crypto', 'bitcoin', 'profit', 'keuntungan', 'return', 'dividen'), context=('dijamin', 'pasti', 'tanpa risiko', 'cepat kaya', 'modal kecil', 'transfer', 'deposit', 'profit pasti', 'untung besar'), window=160, skip_negated_triggers=False, skip_negated_context=False),
    KeywordRule(code='keyword.loan_offer', indicator='Tawaran pinjaman dengan syarat tidak wajar', explanation='Penawaran pinjaman disertai klaim pencairan cepat, tanpa jaminan, atau permintaan biaya di muka. Pinjaman resmi tidak meminta pembayaran awal melalui kanal pribadi.', category='loan', weight=10, severity='medium', triggers=('pinjaman', 'kredit', 'dana tunai', 'pinjol', 'modal usaha'), context=('tanpa jaminan', 'cair', 'biaya admin', 'transfer', 'limit', 'bunga rendah', 'cepat', 'syarat mudah'), window=160, skip_negated_triggers=False, skip_negated_context=False),
    KeywordRule(code='keyword.personal_data_request', indicator='Permintaan data pribadi', explanation='Teks meminta data pribadi seperti KTP, NIK, selfie, atau nomor kartu. Data tersebut dapat disalahgunakan untuk penipuan identitas atau pembukaan akun.', category='personal_data', weight=18, severity='high', triggers=('data pribadi', 'nomor ktp', 'ktp', 'nik', 'selfie', 'foto ktp', 'nomor kartu', 'tanggal lahir', 'alamat lengkap'), context=('kirim', 'kirimkan', 'berikan', 'unggah', 'upload', 'foto', 'isi', 'lengkapi', 'konfirmasi', 'verifikasi'), window=160, skip_negated_triggers=True, skip_negated_context=True),
    KeywordRule(code='keyword.account_verification', indicator='Ajakan verifikasi/aktivasi akun', explanation='Teks meminta verifikasi atau aktivasi akun melalui tautan, login, atau pengisian data. Pastikan kanal yang digunakan benar-benar resmi sebelum memasukkan informasi apa pun.', category='credential', weight=14, severity='medium', triggers=('verifikasi akun', 'aktivasi akun', 'perbarui data', 'update data', 'pulihkan akun', 'buka blokir'), context=('klik', 'link', 'login', 'masuk', 'konfirmasi', 'segera', 'data', 'isi'), window=160, skip_negated_triggers=False, skip_negated_context=False),
    KeywordRule(code='keyword.contact_redirect', indicator='Pengalihan ke kontak pribadi', explanation='Pesan mengarahkan ke kontak atau kanal pribadi (nomor pribadi, WhatsApp, Telegram, DM). Penipu sering memindahkan percakapan dari kanal resmi agar tidak terpantau.', category='contact', weight=8, severity='low', triggers=('hubungi', 'chat', 'whatsapp', 'telegram', 'dm', 'direct message'), context=('nomor pribadi', 'chat pribadi', 'wa pribadi', 'telegram', 'dm', 'direct message', 'admin pribadi'), window=160, skip_negated_triggers=False, skip_negated_context=False),
    KeywordRule(code='keyword.refund_trick', indicator='Skema pengembalian dana/transfer balik', explanation='Teks menyebut refund, salah transfer, atau kelebihan transfer dan meminta tindakan lanjutan. Skema ini sering dipakai untuk memancing korban mentransfer uang atau data.', category='payment', weight=12, severity='medium', triggers=('refund', 'pengembalian dana', 'kelebihan transfer', 'salah transfer'), context=('klik', 'konfirmasi', 'hubungi', 'kirim', 'transfer balik', 'data rekening'), window=160, skip_negated_triggers=False, skip_negated_context=False),
)


def _matching_positions(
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
    context_terms: tuple[str, ...],
    window: int,
    skip_negated: bool,
) -> list[str]:
    if not trigger_positions:
        return []
    matched: list[str] = []
    for term in context_terms:
        for position in term_positions(normalized, term):
            if skip_negated and has_negation_near(normalized, position):
                continue
            if any(
                abs(position - trigger) <= window
                for _, trigger in trigger_positions
            ):
                matched.append(term)
                break
    return matched


def analyze_keywords(text: str) -> list[Finding]:
    """Run all contextual keyword rules against ``text``."""

    normalized = normalize_text(text)
    if not normalized:
        return []

    findings: list[Finding] = []
    for rule in RULES:
        trigger_positions = _matching_positions(
            normalized, rule.triggers, rule.skip_negated_triggers
        )
        if not trigger_positions:
            continue
        context_matches = _context_matches(
            normalized,
            trigger_positions,
            rule.context,
            rule.window,
            rule.skip_negated_context,
        )
        if not context_matches:
            continue
        triggers = [term for term, _ in trigger_positions]
        findings.append(
            Finding(
                code=rule.code,
                indicator=rule.indicator,
                explanation=rule.explanation,
                category=rule.category,
                weight=rule.weight,
                severity=rule.severity,
                module=MODULE,
                evidence=safe_evidence(triggers + context_matches[:2]),
            )
        )
    return findings
