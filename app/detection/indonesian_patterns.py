"""Indonesian scam scenario recognition.

Brand-scenario rules and generic Indonesian scenario rules are combined. A rule
only fires when a brand (or trigger) and the associated action/context appear
close together, and legitimate warnings are excluded.
"""

from __future__ import annotations

from dataclasses import dataclass

from .brands import Brand, brands_in_text
from .models import Finding
from .text_utils import (
    has_negation_near,
    has_warning_after,
    normalize_text,
    safe_evidence,
    term_positions,
)


MODULE = "Indonesian Scam Pattern Recognition"

BANK_ACTIONS = ('otp', 'kode otp', 'pin', 'kode pin', 'password', 'kata sandi', 'kode verifikasi', 'verifikasi akun', 'update data', 'perbarui data', 'buka blokir', 'akun diblokir', 'klik link', 'link verifikasi', 'aktivasi akun', 'pulihkan akun', 'data rekening', 'kirim kode')

EWALLET_ACTIONS = ('otp', 'kode otp', 'pin', 'kode pin', 'kode verifikasi', 'verifikasi akun', 'saldo gratis', 'bonus saldo', 'klaim hadiah', 'klik link', 'link verifikasi', 'data rekening', 'pulihkan akun', 'akun diblokir')

MARKETPLACE_ACTIONS = ('otp', 'kode otp', 'pin', 'kode verifikasi', 'verifikasi akun', 'klik link', 'link verifikasi', 'klaim refund', 'klaim hadiah', 'data rekening', 'akun diblokir', 'pulihkan akun')

COURIER_ACTIONS = ('bayar ongkir', 'biaya ongkir', 'ongkir tambahan', 'klik link', 'link pelacakan', 'lacak di link', 'paket tertahan', 'tertahan', 'paket gagal', 'gagal dikirim', 'dikirim ulang', 'resi tidak ditemukan', 'konfirmasi alamat', 'verifikasi alamat', 'otp', 'pin')

TELECOM_ACTIONS = ('klik link', 'link bonus', 'klaim bonus', 'bonus gratis', 'verifikasi akun', 'otp', 'pin', 'pulsa gratis', 'kuota gratis')

UTILITY_ACTIONS = ('tagihan menunggak', 'denda', 'pemutusan', 'klik link', 'link pembayaran', 'verifikasi akun', 'otp')

GOVERNMENT_ACTIONS = ('denda', 'klik link', 'link pembayaran', 'transfer denda', 'verifikasi data', 'bansos', 'subsidi', 'ancaman', 'tilang', 'sita', 'kirim data')

_BRAND_SCENARIOS = {
    'bank': (
        'brand_impersonation',
        ('otp', 'kode otp', 'pin', 'kode pin', 'password', 'kata sandi', 'kode verifikasi', 'verifikasi akun', 'update data', 'perbarui data', 'buka blokir', 'akun diblokir', 'klik link', 'link verifikasi', 'aktivasi akun', 'pulihkan akun', 'data rekening', 'kirim kode'),
        20,
        'Pola penyamaran bank: nama bank digabungkan dengan permintaan kredensial, verifikasi, blokir, atau transfer. Bank resmi tidak meminta OTP/PIN melalui pesan atau tautan.',
    ),
    'ewallet': (
        'brand_impersonation',
        ('otp', 'kode otp', 'pin', 'kode pin', 'kode verifikasi', 'verifikasi akun', 'saldo gratis', 'bonus saldo', 'klaim hadiah', 'klik link', 'link verifikasi', 'data rekening', 'pulihkan akun', 'akun diblokir'),
        16,
        'Pola penyamaran e-wallet: nama layanan digabungkan dengan promo/saldo, kredensial, atau permintaan verifikasi. Promo resmi dapat dicek langsung di aplikasi.',
    ),
    'marketplace': (
        'brand_impersonation',
        ('otp', 'kode otp', 'pin', 'kode verifikasi', 'verifikasi akun', 'klik link', 'link verifikasi', 'klaim refund', 'klaim hadiah', 'data rekening', 'akun diblokir', 'pulihkan akun'),
        12,
        'Nama marketplace digabungkan dengan permintaan verifikasi, klaim, refund, atau kredensial. Verifikasi hanya melalui aplikasi resmi.',
    ),
    'courier': (
        'delivery',
        ('bayar ongkir', 'biaya ongkir', 'ongkir tambahan', 'klik link', 'link pelacakan', 'lacak di link', 'paket tertahan', 'tertahan', 'paket gagal', 'gagal dikirim', 'dikirim ulang', 'resi tidak ditemukan', 'konfirmasi alamat', 'verifikasi alamat', 'otp', 'pin'),
        14,
        'Pola scam pengiriman: nama kurir digabungkan dengan paket tertahan, ongkir, atau tautan pelacakan. Lacak paket hanya melalui aplikasi/situs resmi kurir.',
    ),
    'telecom': (
        'brand_impersonation',
        ('klik link', 'link bonus', 'klaim bonus', 'bonus gratis', 'verifikasi akun', 'otp', 'pin', 'pulsa gratis', 'kuota gratis'),
        10,
        'Nama operator digabungkan dengan bonus/pulsa/verifikasi. Cek promo melalui aplikasi resmi.',
    ),
    'utility': (
        'brand_impersonation',
        ('tagihan menunggak', 'denda', 'pemutusan', 'klik link', 'link pembayaran', 'verifikasi akun', 'otp'),
        12,
        'Nama layanan utilitas digabungkan dengan tagihan/denda/pemutusan. Verifikasi tagihan melalui kanal resmi.',
    ),
    'government': (
        'government',
        ('denda', 'klik link', 'link pembayaran', 'transfer denda', 'verifikasi data', 'bansos', 'subsidi', 'ancaman', 'tilang', 'sita', 'kirim data'),
        20,
        'Pola penyamaran instansi pemerintah: nama instansi digabungkan dengan denda, pembayaran, bansos, atau ancaman. Instansi resmi tidak menagih melalui pesan pribadi.',
    ),
}


@dataclass(frozen=True)
class ScenarioRule:
    code: str
    indicator: str
    explanation: str
    category: str
    weight: int
    severity: str
    triggers: tuple[str, ...]
    context: tuple[str, ...]


SCENARIO_RULES = (
    ScenarioRule(code='id.bank_impersonation', indicator='Pola penipuan perbankan', explanation='Pola penyamaran bank: nama bank digabungkan dengan permintaan kredensial, verifikasi, blokir, atau transfer. Bank resmi tidak meminta OTP/PIN melalui pesan atau tautan.', category='brand_impersonation', weight=14, severity='medium', triggers=('bank', 'm-banking', 'internet banking', 'mobile banking'), context=('otp', 'kode otp', 'pin', 'kode pin', 'password', 'kata sandi', 'kode verifikasi', 'verifikasi akun', 'update data', 'perbarui data', 'buka blokir', 'akun diblokir', 'klik link', 'link verifikasi', 'aktivasi akun', 'pulihkan akun', 'data rekening', 'kirim kode')),
    ScenarioRule(code='id.ewallet_scam', indicator='Pola penipuan e-wallet', explanation='Pola penyamaran e-wallet: nama layanan digabungkan dengan promo/saldo, kredensial, atau permintaan verifikasi. Promo resmi dapat dicek langsung di aplikasi.', category='brand_impersonation', weight=12, severity='medium', triggers=('e-wallet', 'ewallet', 'dompet digital'), context=('otp', 'kode otp', 'pin', 'kode pin', 'kode verifikasi', 'verifikasi akun', 'saldo gratis', 'bonus saldo', 'klaim hadiah', 'klik link', 'link verifikasi', 'data rekening', 'pulihkan akun', 'akun diblokir')),
    ScenarioRule(code='id.delivery_scam', indicator='Pola penipuan pengiriman', explanation='Pola scam pengiriman: nama kurir digabungkan dengan paket tertahan, ongkir, atau tautan pelacakan. Lacak paket hanya melalui aplikasi/situs resmi kurir.', category='delivery', weight=12, severity='medium', triggers=('paket', 'kurir', 'ekspedisi', 'resi'), context=('bayar ongkir', 'biaya ongkir', 'ongkir tambahan', 'klik link', 'link pelacakan', 'lacak di link', 'paket tertahan', 'tertahan', 'paket gagal', 'gagal dikirim', 'dikirim ulang', 'resi tidak ditemukan', 'konfirmasi alamat', 'verifikasi alamat', 'otp', 'pin')),
    ScenarioRule(code='id.job_scam', indicator='Pola lowongan kerja palsu', explanation='Tawaran kerja disertai biaya pendaftaran, deposit, atau pembayaran di muka. Rekrutmen resmi tidak memungut biaya dari pelamar.', category='job', weight=13, severity='medium', triggers=('lowongan', 'loker', 'rekrutmen'), context=('biaya', 'deposit', 'transfer', 'bayar', 'admin', 'training', 'gaji besar')),
    ScenarioRule(code='id.prize_scam', indicator='Pola penipuan hadiah/undian', explanation='Klaim menang/undian disertai permintaan biaya, pajak, transfer, atau data pribadi. Hadiah resmi tidak meminta pembayaran atau kredensial melalui pesan.', category='prize', weight=11, severity='medium', triggers=('undian', 'hadiah', 'pemenang', 'menang'), context=('biaya', 'pajak', 'transfer', 'klaim', 'klik link', 'data')),
    ScenarioRule(code='id.government_scam', indicator='Pola penipuan instansi pemerintah', explanation='Nama instansi/urusan pemerintah digabungkan dengan denda, bansos, subsidi, pembayaran, atau permintaan data. Instansi resmi tidak menagih pembayaran melalui pesan pribadi.', category='government', weight=12, severity='medium', triggers=('pemerintah', 'instansi', 'dinas', 'kementerian', 'bpjs', 'pajak', 'imigrasi'), context=('denda', 'bansos', 'subsidi', 'transfer', 'klik link', 'link pembayaran', 'verifikasi data', 'kirim data', 'ancaman', 'tilang', 'sita')),
    ScenarioRule(code='id.investment_scam', indicator='Pola investasi palsu', explanation='Topik investasi/trading digabungkan dengan janji pasti untung atau tanpa risiko. Investasi yang menjamin keuntungan merupakan indikator risiko tinggi.', category='investment', weight=14, severity='medium', triggers=('investasi', 'trading', 'crypto', 'bitcoin'), context=('dijamin', 'pasti untung', 'tanpa risiko', 'profit', 'transfer', 'deposit')),
    ScenarioRule(code='id.loan_scam', indicator='Pola pinjaman ilegal/palsu', explanation='Tawaran pinjaman disertai biaya di muka atau pencairan instan tanpa verifikasi. Pinjaman resmi tidak meminta transfer biaya ke rekening pribadi.', category='loan', weight=12, severity='medium', triggers=('pinjaman', 'pinjol', 'dana tunai'), context=('biaya admin', 'transfer', 'deposit', 'tanpa jaminan', 'cair')),
    ScenarioRule(code='id.romance_scam', indicator='Pola romance scam', explanation='Pesan bernada hubungan personal disertai permintaan uang, tiket, atau biaya. Permintaan transfer dari kenalan online yang belum terverifikasi perlu diwaspadai.', category='romance', weight=10, severity='medium', triggers=('sayang', 'cinta', 'tunangan', 'pacaran'), context=('transfer', 'biaya', 'tiket', 'bea cukai', 'modal', 'utang')),
)


def _brand_action_match(
    normalized: str, brands: list[Brand], scenario: str
) -> tuple[Brand, str] | None:
    category, actions, _weight, _explanation = _BRAND_SCENARIOS[scenario]
    matched_brands = [brand for brand in brands if brand.category == scenario]
    if not matched_brands:
        return None

    brand_positions: list[tuple[Brand, int]] = []
    for brand in matched_brands:
        for token in brand.tokens:
            for position in term_positions(normalized, token):
                brand_positions.append((brand, position))
    if not brand_positions:
        return None

    for action in actions:
        for position in term_positions(normalized, action):
            if has_negation_near(normalized, position):
                continue
            if has_warning_after(normalized, position):
                continue
            for brand, brand_position in brand_positions:
                if abs(position - brand_position) <= 160:
                    return (brand, action)
    return None


def analyze_indonesian_patterns(text: str) -> list[Finding]:
    """Detect Indonesian scam scenarios in ``text``."""

    normalized = normalize_text(text)
    if not normalized:
        return []

    brands = brands_in_text(normalized)
    findings: list[Finding] = []
    matched_categories: set[str] = set()

    for scenario, (category, actions, weight, explanation) in _BRAND_SCENARIOS.items():
        match = _brand_action_match(normalized, brands, scenario)
        if not match:
            continue
        brand, action = match
        matched_categories.add(scenario)
        findings.append(
            Finding(
                code=f"id.{scenario}_impersonation",
                indicator=f"Indikasi penyamaran {brand.label}",
                explanation=explanation,
                category=category,
                weight=weight,
                severity="high" if weight >= 18 else "medium",
                module=MODULE,
                evidence=safe_evidence([brand.label, action]),
            )
        )

    for rule in SCENARIO_RULES:
        generic_for_brand = {
            "bank": "id.bank_impersonation",
            "ewallet": "id.ewallet_scam",
            "courier": "id.delivery_scam",
            "government": "id.government_scam",
        }
        if any(
            scenario in matched_categories and rule.code == rule_code
            for scenario, rule_code in generic_for_brand.items()
        ):
            continue

        trigger_hits = [
            (term, term_positions(normalized, term))
            for term in rule.triggers
        ]
        trigger_terms = [
            term for term, positions in trigger_hits if positions
        ]
        if not trigger_terms:
            continue

        matched_context: list[str] = []
        for term in rule.context:
            for position in term_positions(normalized, term):
                if has_negation_near(normalized, position) or has_warning_after(
                    normalized, position
                ):
                    continue
                if any(
                    abs(position - trigger_position) <= 160
                    for _, positions in trigger_hits
                    for trigger_position in positions
                ):
                    matched_context.append(term)
                    break
        if not matched_context:
            continue

        findings.append(
            Finding(
                code=rule.code,
                indicator=rule.indicator,
                explanation=rule.explanation,
                category=rule.category,
                weight=rule.weight,
                severity=rule.severity,
                module=MODULE,
                evidence=safe_evidence(trigger_terms[:2] + matched_context[:2]),
            )
        )

    return findings
