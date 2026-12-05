"""Known brands and their official domains.

Combined dataset used for *lookalike/impersonation* checks. These lists are not
a reputation database and a match alone is never treated as proof of fraud.

Two consumers share this data without duplicating entries:

* HEAD style (:mod:`app.detection.url_analysis`) reads attributes:
  ``brand.key``, ``brand.label``, ``brand.category``, ``brand.tokens``,
  ``brand.domains``; helpers :func:`brands_in_text`,
  :func:`brand_matches_for_host`.
* incoming style (:mod:`app.detection.checks.brand_impersonation`,
  :mod:`app.detection.checks.domain_similarity`) reads mapping keys:
  ``brand["name"]``, ``brand["aliases"]``, ``brand["official_domains"]``;
  helper :func:`official_domains`.

:class:`Brand` therefore also supports ``brand[...]`` access. Brands from both
sides are merged by ``key`` (tokens/aliases and official domains unioned) so no
brand appears twice.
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

    def __getitem__(self, item: str):
        """Support incoming ``brand[...]`` mapping-style access."""
        aliases = {
            "key": self.key,
            "name": self.label,
            "label": self.label,
            "category": self.category,
            "tokens": self.tokens,
            "aliases": self.tokens,
            "domains": self.domains,
            "official_domains": self.domains,
        }
        if item in aliases:
            return aliases[item]
        raise KeyError(item)


# --- HEAD dataset (Indonesian-focused) -------------------------------------
_HEAD_BRANDS = (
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

# --- incoming dataset (merged by key) --------------------------------------
_INCOMING_BRANDS = (
    Brand(key='bca', label='Bank BCA', category='bank', tokens=('bca', 'bankbca', 'klikbca'), domains=frozenset({'bca.co.id', 'klikbca.com'})),
    Brand(key='mandiri', label='Bank Mandiri', category='bank', tokens=('mandiri', 'bankmandiri'), domains=frozenset({'bankmandiri.co.id', 'mandiri.co.id'})),
    Brand(key='bri', label='Bank BRI', category='bank', tokens=('bri', 'bankbri'), domains=frozenset({'bri.co.id'})),
    Brand(key='bni', label='Bank BNI', category='bank', tokens=('bni', 'bankbni'), domains=frozenset({'bni.co.id'})),
    Brand(key='cimb', label='CIMB Niaga', category='bank', tokens=('cimb', 'cimbniaga'), domains=frozenset({'cimbniaga.co.id'})),
    Brand(key='permata', label='PermataBank', category='bank', tokens=('permata', 'permatabank'), domains=frozenset({'permatabank.com', 'permatabank.co.id'})),
    Brand(key='gopay', label='GoPay', category='ewallet', tokens=('gopay',), domains=frozenset({'gopay.co.id', 'gojek.co.id', 'gojek.com'})),
    Brand(key='ovo', label='OVO', category='ewallet', tokens=('ovo',), domains=frozenset({'ovo.id'})),
    Brand(key='dana', label='DANA', category='ewallet', tokens=('dana',), domains=frozenset({'dana.id'})),
    Brand(key='shopeepay', label='ShopeePay', category='ewallet', tokens=('shopeepay',), domains=frozenset({'shopeepay.co.id', 'shopee.co.id'})),
    Brand(key='linkaja', label='LinkAja', category='ewallet', tokens=('linkaja',), domains=frozenset({'linkaja.id'})),
    Brand(key='tokopedia', label='Tokopedia', category='marketplace', tokens=('tokopedia',), domains=frozenset({'tokopedia.com'})),
    Brand(key='shopee', label='Shopee', category='marketplace', tokens=('shopee',), domains=frozenset({'shopee.co.id'})),
    Brand(key='bukalapak', label='Bukalapak', category='marketplace', tokens=('bukalapak',), domains=frozenset({'bukalapak.com'})),
    Brand(key='lazada', label='Lazada', category='marketplace', tokens=('lazada',), domains=frozenset({'lazada.co.id'})),
    Brand(key='jne', label='JNE', category='courier', tokens=('jne',), domains=frozenset({'jne.co.id'})),
    Brand(key='jnt', label='J&T Express', category='courier', tokens=('jnt',), domains=frozenset({'jnt.co.id'})),
    Brand(key='sicepat', label='SiCepat', category='courier', tokens=('sicepat',), domains=frozenset({'sicepat.com'})),
    Brand(key='anteraja', label='AnterAja', category='courier', tokens=('anteraja',), domains=frozenset({'anteraja.id'})),
    Brand(key='paypal', label='PayPal', category='payment', tokens=('paypal',), domains=frozenset({'paypal.com'})),
    # Verified official service domains whose registrable label merely
    # *contains* a brand token (googleapis, amazonaws, microsoftonline).
    # Listing the registrable domain -- not a broad suffix wildcard -- keeps
    # lookalikes such as ``googleapis.com.evil.com`` flaggable (their
    # registrable domain is ``evil.com``, not an official domain).
    Brand(key='google', label='Google', category='tech', tokens=('google',), domains=frozenset({'google.com', 'googleapis.com'})),
    Brand(key='microsoft', label='Microsoft', category='tech', tokens=('microsoft',), domains=frozenset({'microsoft.com', 'microsoftonline.com'})),
    Brand(key='apple', label='Apple', category='tech', tokens=('apple',), domains=frozenset({'apple.com'})),
    Brand(key='amazon', label='Amazon', category='marketplace', tokens=('amazon',), domains=frozenset({'amazon.com', 'amazonaws.com'})),
    Brand(key='facebook', label='Facebook', category='social', tokens=('facebook',), domains=frozenset({'facebook.com'})),
    Brand(key='instagram', label='Instagram', category='social', tokens=('instagram',), domains=frozenset({'instagram.com'})),
    Brand(key='whatsapp', label='WhatsApp', category='social', tokens=('whatsapp',), domains=frozenset({'whatsapp.com'})),
    Brand(key='netflix', label='Netflix', category='media', tokens=('netflix',), domains=frozenset({'netflix.com'})),
    Brand(key='kemenkeu', label='Kementerian Keuangan', category='government', tokens=('kemenkeu',), domains=frozenset({'kemenkeu.go.id'})),
    Brand(key='pajak', label='Direktorat Jenderal Pajak', category='government', tokens=('pajak', 'djp'), domains=frozenset({'pajak.go.id'})),
    Brand(key='bssn', label='BSSN', category='government', tokens=('bssn',), domains=frozenset({'bssn.go.id'})),
    Brand(key='kominfo', label='Kominfo', category='government', tokens=('kominfo',), domains=frozenset({'kominfo.go.id'})),
)


def _combine_brands(*groups: tuple[Brand, ...]) -> tuple[Brand, ...]:
    """Merge brand lists by ``key``; union tokens and official domains."""
    merged: dict[str, Brand] = {}
    for group in groups:
        for brand in group:
            existing = merged.get(brand.key)
            if existing is None:
                merged[brand.key] = brand
                continue
            merged[brand.key] = Brand(
                key=existing.key,
                label=existing.label or brand.label,
                category=existing.category or brand.category,
                tokens=tuple(dict.fromkeys(existing.tokens + brand.tokens)),
                domains=frozenset(existing.domains | brand.domains),
            )
    return tuple(merged.values())


BRANDS = _combine_brands(_HEAD_BRANDS, _INCOMING_BRANDS)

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


def official_domains() -> frozenset:
    """Return every official registrable domain in the dataset (incoming)."""
    return frozenset(
        domain.lower()
        for brand in BRANDS
        for domain in brand.domains
    )
