"""Static URL analysis.

The URL text is parsed locally and never fetched, resolved, or opened. Findings
cover structure, obfuscation, transport, and brand-impersonation signals.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlparse

import tldextract

from .brands import BRANDS, Brand, brand_matches_for_host
from .models import Finding
from .text_utils import MAX_URL_LENGTH, sanitize_text, term_positions


MAX_URL_LENGTH = 2000
MODULE = "URL Analysis"

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_SHORTENER_DOMAINS = {
    "adf.ly", "bit.do", "bit.ly", "cutt.ly", "goo.gl", "is.gd", "lnkd.in",
    "ow.ly", "rb.gy", "rebrand.ly", "s.id", "shorte.st", "shorturl.at",
    "t.co", "t.ly", "tiny.cc", "tinyurl.com",
}

_SUSPICIOUS_TLDS = {
    "bar", "buzz", "cam", "cf", "cfd", "click", "club", "country", "cyou",
    "ga", "gq", "icu", "link", "live", "ml", "monster", "mov", "quest",
    "rest", "sbs", "shop", "support", "tk", "top", "vip", "work", "xyz",
    "zip",
}

_SENSITIVE_URL_TERMS = (
    "login", "signin", "verify", "verifikasi", "secure", "account", "akun",
    "update", "otp", "pin", "password", "bonus", "hadiah", "klaim",
    "pulihkan", "unlock", "konfirmasi", "transfer", "payment", "invoice",
    "wallet", "banking",
)

_DANGEROUS_EXTENSIONS = (
    ".exe", ".apk", ".scr", ".msi", ".bat", ".cmd", ".js", ".vbs", ".jar",
    ".zip", ".rar", ".7z", ".iso", ".docm", ".xlsm", ".pptm",
)

_INTERNAL_NAMES = (".local", ".internal", ".lan", ".home", ".corp", ".localhost")

_INTERNAL_HOSTS = {"internal", "intranet", "local", "localhost"}


@dataclass(frozen=True)
class HostParts:
    subdomain: str
    domain: str
    suffix: str
    registered: str


@dataclass(frozen=True)
class ParsedTarget:
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    username: str
    password: str
    parts: HostParts
    is_ip: bool
    is_internal: bool
    explicit_scheme: bool


def _split_host(host: str) -> HostParts:
    if _EXTRACTOR:
        extracted = _EXTRACTOR(host)
        suffix = extracted.suffix or ""
        domain = extracted.domain or ""
        subdomain = extracted.subdomain or ""
        registered = (
            f"{domain}.{suffix}" if domain and suffix else host
        )
        return HostParts(
            subdomain=subdomain,
            domain=domain,
            suffix=suffix,
            registered=registered,
        )

    labels = [label for label in host.split(".") if label]
    if len(labels) >= 2:
        suffix = ".".join(labels[-2:])
        domain = labels[-3] if len(labels) >= 3 else labels[-2]
        subdomain = ".".join(labels[:-2]) if len(labels) > 2 else ""
        return HostParts(
            subdomain=subdomain,
            domain=domain,
            suffix=suffix,
            registered=f"{domain}.{suffix}",
        )
    return HostParts(
        subdomain="", domain=host, suffix="", registered=host
    )


def _address_flags(host: str) -> tuple[bool, bool]:
    """Return ``(is_ip, is_internal)`` for a hostname."""

    candidate = host.strip("[]")
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        is_internal_name = host in _INTERNAL_HOSTS or host.endswith(
            _INTERNAL_NAMES
        )
        return (False, is_internal_name)

    is_internal = (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
        or not address.is_global
    )
    return (True, is_internal)


def _invalid_finding(
    indicator: str,
    explanation: str,
    evidence: str = "",
    module: str = MODULE,
) -> Finding:
    return Finding(
        code="url.invalid_url",
        indicator=indicator,
        explanation=explanation,
        category="invalid_input",
        weight=0,
        severity="info",
        module=module,
        evidence=evidence[:120],
    )


def _parse_target(
    raw: str, module: str = MODULE
) -> tuple[ParsedTarget | None, list[Finding]]:
    text = sanitize_text(raw, MAX_URL_LENGTH)
    if not text:
        return None, [
            _invalid_finding(
                "URL kosong",
                "Tidak ada URL yang dapat dianalisis.",
                module=module,
            )
        ]

    lowered = text.lower()
    if re.match(r"^(javascript|data|file|vbscript|ftp|mailto):", lowered):
        return None, [
            _invalid_finding(
                "Skema URL tidak dianalisis",
                "ScamCheck hanya menganalisis URL HTTP/HTTPS. Skema lain "
                "tidak dibuka atau diproses.",
                module=module,
            )
        ]

    if "://" in lowered and not re.match(r"^https?://", lowered):
        return None, [
            _invalid_finding(
                "Skema URL tidak didukung",
                "Hanya URL dengan skema HTTP atau HTTPS yang dianalisis.",
                module=module,
            )
        ]

    explicit_scheme = bool(re.match(r"^https?://", lowered))
    candidate = text
    if lowered.startswith("//"):
        candidate = "http:" + text
    elif not explicit_scheme:
        candidate = "http://" + text

    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    if scheme not in {"http", "https"} or not host:
        return None, [
            _invalid_finding(
                "URL tidak valid",
                "Host atau skema URL tidak dapat dikenali. Periksa kembali "
                "format URL.",
                module=module,
            )
        ]

    try:
        port = parsed.port
    except ValueError:
        return None, [
            _invalid_finding(
                "Port URL tidak valid",
                "URL memuat nomor port yang tidak valid sehingga tidak dapat "
                "dianalisis dengan aman.",
                module=module,
            )
        ]

    is_ip, is_internal = _address_flags(host)
    if (
        not is_ip
        and "." not in host
        and host not in _INTERNAL_HOSTS
        and not host.endswith(_INTERNAL_NAMES)
    ):
        return None, [
            _invalid_finding(
                "Host tidak valid",
                "Host URL tidak memiliki domain yang valid. Contoh format: "
                "https://example.com/login",
                evidence=host,
                module=module,
            )
        ]

    return (
        ParsedTarget(
            scheme=scheme,
            host=host,
            port=port,
            path=parsed.path or "",
            query=parsed.query or "",
            username=parsed.username or "",
            password=parsed.password or "",
            parts=_split_host(host),
            is_ip=is_ip,
            is_internal=is_internal,
            explicit_scheme=explicit_scheme,
        ),
        [],
    )


def _finding(
    code: str,
    indicator: str,
    explanation: str,
    category: str,
    weight: int,
    severity: str,
    evidence: str = "",
    module: str = MODULE,
) -> Finding:
    return Finding(
        code=f"url.{code}",
        indicator=indicator,
        explanation=explanation,
        category=category,
        weight=weight,
        severity=severity,
        module=module,
        evidence=evidence[:120],
    )


def analyze_url(raw_url: str, module: str = MODULE) -> list[Finding]:
    """Analyze a URL string and return explainable indicators."""

    target, findings = _parse_target(raw_url, module=module)
    if target is None:
        return findings

    def add(**kwargs) -> None:
        findings.append(_finding(module=module, **kwargs))

    if target.is_internal:
        add(
            code="internal_target",
            indicator="URL mengarah ke alamat internal/privat",
            explanation=(
                "Host URL menunjuk ke alamat IP privat, loopback, atau nama "
                "internal. ScamCheck tidak melakukan koneksi ke alamat "
                "internal; temuan ini hanya berdasarkan teks URL."
            ),
            category="internal_target",
            weight=18,
            severity="high",
            evidence=target.host,
        )
    elif target.is_ip:
        add(
            code="ip_literal_host",
            indicator="URL menggunakan alamat IP langsung",
            explanation=(
                "URL menggunakan alamat IP sebagai host, bukan nama domain. "
                "Ini dapat dipakai untuk menyembunyikan identitas situs, "
                "tetapi bukan bukti penipuan dengan sendirinya."
            ),
            category="domain",
            weight=18,
            severity="high",
            evidence=target.host,
        )

    if target.username or target.password:
        add(
            code="credentials_in_url",
            indicator="URL memuat kredensial di depan host",
            explanation=(
                "URL menyisipkan username/password sebelum host (pola "
                "user@host). Pola ini dapat menyamarkan tujuan sebenarnya. "
                "Kredensial tidak ditampilkan atau dikirim ke mana pun."
            ),
            category="url_obfuscation",
            weight=18,
            severity="high",
            evidence="kredensial disembunyikan",
        )

    if "xn--" in target.host or any(ord(char) > 127 for char in target.host):
        add(
            code="punycode_host",
            indicator="Domain menggunakan punycode/karakter non-ASCII",
            explanation=(
                "Host memuat karakter non-ASCII atau punycode. Karakter mirip "
                "huruf biasa dapat dipakai untuk membuat domain tampak seperti "
                "brand tertentu."
            ),
            category="url_obfuscation",
            weight=18,
            severity="high",
            evidence=target.host,
        )

    registered = target.parts.registered.lower()
    if registered in _SHORTENER_DOMAINS or target.host in _SHORTENER_DOMAINS:
        add(
            code="url_shortener",
            indicator="URL menggunakan layanan pemendek tautan",
            explanation=(
                "Tujuan akhir tautan disembunyikan oleh layanan pemendek. "
                "ScamCheck tidak membuka tautan; verifikasi tujuan melalui "
                "sumber resmi sebelum mengklik."
            ),
            category="url_obfuscation",
            weight=10,
            severity="medium",
            evidence=registered or target.host,
        )

    suffix = (target.parts.suffix or "").lower()
    if suffix in _SUSPICIOUS_TLDS:
        add(
            code="suspicious_tld",
            indicator="Ekstensi domain sering disalahgunakan",
            explanation=(
                f"Domain menggunakan ekstensi .{suffix} yang relatif sering "
                "muncul pada kampanye phishing. Ekstensi ini sendiri bukan "
                "bukti penipuan; perlu dikombinasikan dengan indikator lain."
            ),
            category="domain",
            weight=10,
            severity="medium",
            evidence=f".{suffix}",
        )

    host_brand_reported = False
    for brand, official in brand_matches_for_host(target.host):
        if official:
            continue
        host_brand_reported = True
        add(
            code="brand_impersonation",
            indicator=f"Indikasi penyamaran nama {brand.label}",
            explanation=(
                f"Host memuat nama {brand.label}, tetapi bukan domain resmi "
                "yang terdaftar untuk brand tersebut. Ini indikator "
                "lookalike/impersonation yang perlu diverifikasi, bukan "
                "kepastian penipuan."
            ),
            category="brand_impersonation",
            weight=20,
            severity="high",
            evidence=target.host,
        )

    if not host_brand_reported:
        path_text = unquote(f"{target.path}?{target.query}").lower()
        path_brand: Brand | None = None
        for brand in BRANDS:
            if any(term_positions(path_text, token) for token in brand.tokens):
                path_brand = brand
                break
        if path_brand:
            if (
                suffix in _SUSPICIOUS_TLDS
                or registered in _SHORTENER_DOMAINS
                or target.is_ip
                or any(
                    term_positions(path_text, term)
                    for term in ("login", "verifikasi", "verify", "otp", "pin")
                )
            ):
                add(
                    code="brand_in_path",
                    indicator=(
                        f"Nama {path_brand.label} muncul pada path/query "
                        "domain lain"
                    ),
                    explanation=(
                        f"Path atau query memuat nama {path_brand.label} pada "
                        "domain yang bukan domain resmi brand tersebut. Pola "
                        "ini dapat dipakai untuk menambah kesan tepercaya."
                    ),
                    category="brand_impersonation",
                    weight=12,
                    severity="medium",
                    evidence=path_brand.label,
                )

    sub_labels = [label for label in target.parts.subdomain.split(".") if label]
    complexity = 0
    reasons: list[str] = []
    if len(sub_labels) >= 3:
        complexity += 8
        reasons.append(f"{len(sub_labels)} subdomain")
    if target.host.count("-") >= 3:
        complexity += 8
        reasons.append("banyak tanda hubung")
    if len(target.host) > 40:
        complexity += 6
        reasons.append("host panjang")
    if any(len(label) > 30 for label in target.host.split(".")):
        complexity += 4
        reasons.append("label domain panjang")
    if complexity:
        add(
            code="complex_host",
            indicator="Struktur host tidak lazim",
            explanation=(
                "Host memiliki struktur yang tidak lazim (banyak subdomain, "
                "tanda hubung, atau label panjang). Struktur ini dapat dipakai "
                "untuk menyamarkan tujuan, tetapi juga muncul pada layanan sah."
            ),
            category="url_structure",
            weight=min(15, complexity),
            severity="medium" if complexity >= 10 else "low",
            evidence=", ".join(reasons),
        )

    if target.port is not None and target.port not in {80, 443, 8080, 8443}:
        add(
            code="nonstandard_port",
            indicator="Port jaringan tidak standar",
            explanation=(
                f"URL menggunakan port {target.port}. Port non-standar dapat "
                "ditemukan pada layanan sah, tetapi juga dipakai untuk "
                "menghindari pemantauan."
            ),
            category="url_structure",
            weight=6,
            severity="low",
            evidence=str(target.port),
        )

    if target.scheme == "http" and target.explicit_scheme:
        add(
            code="no_https",
            indicator="Tidak menggunakan HTTPS",
            explanation=(
                "URL menggunakan HTTP sehingga koneksi tidak terenkripsi. Ini "
                "bukan bukti penipuan, tetapi data yang dikirim melalui "
                "halaman tersebut berisiko disadap."
            ),
            category="transport",
            weight=4,
            severity="low",
            evidence="http",
        )

    combined_text = unquote(f"{target.path}?{target.query}").lower()
    matched_terms = [
        term
        for term in _SENSITIVE_URL_TERMS
        if term_positions(combined_text, term)
    ]
    if matched_terms:
        weight = 10 if len(matched_terms) >= 3 else 6
        add(
            code="sensitive_path_terms",
            indicator="Path/query memuat istilah sensitif",
            explanation=(
                "Path atau query memuat istilah yang sering dipakai halaman "
                "login/verifikasi. Periksa kembali domain sebelum memasukkan "
                "data apa pun."
            ),
            category="url_content",
            weight=weight,
            severity="medium" if weight >= 10 else "low",
            evidence=", ".join(matched_terms[:4]),
        )

    path_lower = target.path.lower()
    dangerous_extension = next(
        (ext for ext in _DANGEROUS_EXTENSIONS if path_lower.endswith(ext)), ""
    )
    if dangerous_extension:
        add(
            code="dangerous_file",
            indicator="Tautan mengarah ke file berisiko",
            explanation=(
                f"URL berakhir dengan {dangerous_extension}. File eksekusi/"
                "arsip dari sumber tak dikenal dapat berisi malware; jangan "
                "membuka tanpa verifikasi."
            ),
            category="payload",
            weight=16,
            severity="high",
            evidence=dangerous_extension,
        )

    encoded_count = raw_url.count("%")
    if encoded_count >= 5 or "%00" in raw_url.lower():
        add(
            code="heavy_encoding",
            indicator="URL banyak menggunakan encoding",
            explanation=(
                "URL memuat banyak karakter yang di-encode. Encoding dapat "
                "menyembunyikan tujuan atau parameter sebenarnya, meskipun "
                "juga umum pada URL yang sah."
            ),
            category="url_obfuscation",
            weight=6,
            severity="low",
            evidence=f"{encoded_count} encoding",
        )

    if len(raw_url) > 200:
        add(
            code="very_long_url",
            indicator="URL sangat panjang",
            explanation=(
                "URL jauh lebih panjang dari biasanya. URL panjang dapat "
                "dipakai untuk menyembunyikan parameter atau tujuan akhir."
            ),
            category="url_structure",
            weight=8,
            severity="low",
            evidence=f"{len(raw_url)} karakter",
        )
    elif len(raw_url) > 120:
        add(
            code="long_url",
            indicator="URL relatif panjang",
            explanation=(
                "URL relatif panjang. Panjang URL bukan bukti penipuan, tetapi "
                "dapat menyulitkan pemeriksaan tujuan secara manual."
            ),
            category="url_structure",
            weight=4,
            severity="low",
            evidence=f"{len(raw_url)} karakter",
        )

    return findings
