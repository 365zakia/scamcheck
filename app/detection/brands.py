"""Known Indonesian brands and their official domains.

These lists are used only for *lookalike/impersonation* checks. They are not a
reputation database and a match alone is never treated as proof of fraud.
"""

from __future__ import annotations

from dataclasses import dataclass

from .text_utils import term_positions


@dataclass(frozen=True)
class Brand:
    key: str
    label: str
    category: str
    tokens: tuple[str, ...]
    domains: frozenset[str]


BRANDS = (
    Brand(key='bca', label='BCA', category='bank', tokens=('bca',), domains=frozenset({'bca.co.id'})),
    Brand(key='mandiri', label='Bank Mandiri', category='bank', tokens=('mandiri',), domains=frozenset({'bankmandiri.co.id'})),
    Brand(key='bri', label='BRI', category='bank', tokens=('bri',), domains=frozenset({'bri.co.id'})),
    Brand(key='bni', label='BNI', category='bank', tokens=('bni',), domains=frozenset({'bni.co.id'})),
    Brand(key='cimb', label='CIMB Niaga', category='bank', tokens=('cimb', 'cimbniaga'), domains=frozenset({'cimbniaga.co.id'})),
    Brand(key='permata', label='PermataBank', category='bank', tokens=('permata',), domains=frozenset({'permatabank.co.id', 'permatabank.com'})),
    Brand(key='danamon', label='Bank Danamon', category='bank', tokens=('danamon',), domains=frozenset({'danamon.co.id'})),
    Brand(key='btn', label='Bank BTN', category='bank', tokens=('btn',), domains=frozenset({'btn.co.id'})),
    Brand(key='bsi', label='BSI', category='bank', tokens=('bsi', 'bankbsi'), domains=frozenset({'bankbsi.co.id'})),
    Brand(key='bjb', label='Bank BJB', category='bank', tokens=('bjb',), domains=frozenset({'bankbjb.co.id'})),
    Brand(key='jago', label='Bank Jago', category='bank', tokens=('bankjago', 'jago'), domains=frozenset({'bankjago.com', 'jago.com'})),
    Brand(key='seabank', label='SeaBank', category='bank', tokens=('seabank',), domains=frozenset({'seabank.co.id'})),
    Brand(key='jenius', label='Jenius', category='bank', tokens=('jenius',), domains=frozenset({'jenius.com'})),
    Brand(key='blu', label='blu by BCA Digital', category='bank', tokens=('blubybank',), domains=frozenset({'blubybank.com'})),
    Brand(key='ovo', label='OVO', category='ewallet', tokens=('ovo',), domains=frozenset({'ovo.id'})),
    Brand(key='dana', label='DANA', category='ewallet', tokens=('dana',), domains=frozenset({'dana.id'})),
    Brand(key='gopay', label='GoPay', category='ewallet', tokens=('gopay',), domains=frozenset({'gojek.co.id', 'gojek.com', 'gopay.co.id'})),
    Brand(key='shopeepay', label='ShopeePay', category='ewallet', tokens=('shopeepay',), domains=frozenset({'shopee.co.id', 'shopeepay.co.id'})),
    Brand(key='linkaja', label='LinkAja', category='ewallet', tokens=('linkaja',), domains=frozenset({'linkaja.id'})),
    Brand(key='tokopedia', label='Tokopedia', category='marketplace', tokens=('tokopedia',), domains=frozenset({'tokopedia.com'})),
    Brand(key='shopee', label='Shopee', category='marketplace', tokens=('shopee',), domains=frozenset({'shopee.co.id'})),
    Brand(key='bukalapak', label='Bukalapak', category='marketplace', tokens=('bukalapak',), domains=frozenset({'bukalapak.com'})),
    Brand(key='lazada', label='Lazada', category='marketplace', tokens=('lazada',), domains=frozenset({'lazada.co.id'})),
    Brand(key='traveloka', label='Traveloka', category='marketplace', tokens=('traveloka',), domains=frozenset({'traveloka.com'})),
    Brand(key='tiket', label='Tiket.com', category='marketplace', tokens=('tiket',), domains=frozenset({'tiket.com'})),
    Brand(key='jne', label='JNE', category='courier', tokens=('jne',), domains=frozenset({'jne.co.id'})),
    Brand(key='jnt', label='J&T Express', category='courier', tokens=('jnt', 'j&t'), domains=frozenset({'jnt.co.id'})),
    Brand(key='sicepat', label='SiCepat', category='courier', tokens=('sicepat',), domains=frozenset({'sicepat.com'})),
    Brand(key='anteraja', label='AnterAja', category='courier', tokens=('anteraja',), domains=frozenset({'anteraja.id'})),
    Brand(key='posindonesia', label='Pos Indonesia', category='courier', tokens=('posindonesia',), domains=frozenset({'pos.co.id', 'posindonesia.co.id'})),
    Brand(key='telkomsel', label='Telkomsel', category='telecom', tokens=('telkomsel',), domains=frozenset({'telkomsel.com'})),
    Brand(key='indosat', label='Indosat', category='telecom', tokens=('indosat',), domains=frozenset({'indosat.com'})),
    Brand(key='xl', label='XL Axiata', category='telecom', tokens=('xlaxiata',), domains=frozenset({'xl.co.id', 'xlaxiata.co.id'})),
    Brand(key='pln', label='PLN', category='utility', tokens=('pln',), domains=frozenset({'pln.co.id'})),
    Brand(key='bpjs', label='BPJS', category='government', tokens=('bpjs',), domains=frozenset({'bpjs-kesehatan.go.id', 'bpjs.go.id', 'bpjsketenagakerjaan.go.id'})),
    Brand(key='pajak', label='DJP/Pajak', category='government', tokens=('pajak', 'djp'), domains=frozenset({'pajak.go.id'})),
    Brand(key='imigrasi', label='Imigrasi', category='government', tokens=('imigrasi',), domains=frozenset({'imigrasi.go.id'})),
    Brand(key='kemenkeu', label='Kementerian Keuangan', category='government', tokens=('kemenkeu',), domains=frozenset({'kemenkeu.go.id'})),
)

_AMBIGUOUS_TOKENS = frozenset({'dana', 'jago', 'tiket'})

_BRAND_CUES = ('aplikasi', 'akun', 'saldo', 'layanan', 'rekening', 'dompet', 'e-wallet', 'ewallet', 'verifikasi', 'promo', 'hadiah', 'klaim', 'otp', 'pin', 'kode', 'bank', 'login', 'klik', 'top up')

_BRAND_SUFFIXES = (':', '.com', '.id', '.co', ' -')


def _ambiguous_token_supported(normalized_text: str, token: str, position: int) -> bool:
    """Return True when an ambiguous brand token is used as a brand."""
    if token not in _AMBIGUOUS_TOKENS:
        return True
    before = normalized_text[max(0, position - 40):position]
    after = normalized_text[position + len(token):position + len(token) + 20]
    if any(cue in before for cue in _BRAND_CUES):
        return True
    return after.lstrip().startswith(_BRAND_SUFFIXES)


def brands_in_text(normalized_text: str) -> list[Brand]:
    """Return known brands mentioned in normalized text."""
    found: list[Brand] = []
    for brand in BRANDS:
        for token in brand.tokens:
            positions = term_positions(normalized_text, token)
            if any(
                _ambiguous_token_supported(normalized_text, token, position)
                for position in positions
            ):
                found.append(brand)
                break
    return found


def brand_matches_for_host(host: str) -> list[tuple[Brand, bool]]:
    """Return ``(brand, is_official_domain)`` matches for a hostname.

    ``is_official_domain`` is True when the registrable domain is one of the
    brand's official domains. Subdomains of an official domain therefore count
    as official.
    """
    host = (host or "").lower().rstrip(".")
    if not host:
        return []
    matches: list[tuple[Brand, bool]] = []
    for brand in BRANDS:
        if not any(term_positions(host, token) for token in brand.tokens):
            continue
        official = any(
            host == domain or host.endswith("." + domain)
            for domain in brand.domains
        )
        matches.append((brand, official))
    return matches
