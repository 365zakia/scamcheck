"""Email analysis.

The scanner accepts pasted email content/headers. This module parses headers and
HTML fragments locally; it never loads remote images, opens attachments, or
follows links.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from .brands import Brand, brands_in_text
from .checks import brand_impersonation as brand_impersonation_check
from .checks import domain_similarity as domain_similarity_check
from .models import Finding
from .text_utils import normalize_text, safe_evidence, term_positions
from .url_parser import UrlValidationError, parse_url


MODULE = "Email Analysis"

_EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")

_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE
)

_ANCHOR_RE = re.compile(
    r"<a\b[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)

_ATTACHMENT_RE = re.compile(
    r"(?:filename|name)\s*\*?\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^;\s>]+))",
    re.IGNORECASE,
)

_PASSWORD_INPUT_RE = re.compile(
    r"<input\b[^>]*type\s*=\s*[\"']?password", re.IGNORECASE
)

_AUTH_HEADER_RE = re.compile(
    r"(?im)^(authentication-results|received-spf):\s*(.+)$"
)

_FREEMAIL_DOMAINS = {
    "aol.com",
    "gmail.com",
    "googlemail.com",
    "hotmail.com",
    "icloud.com",
    "live.com",
    "mail.com",
    "outlook.com",
    "protonmail.com",
    "yahoo.co.id",
    "yahoo.com",
}

_RISKY_ATTACHMENT_EXTENSIONS = (
    ".exe",
    ".apk",
    ".scr",
    ".msi",
    ".bat",
    ".cmd",
    ".js",
    ".vbs",
    ".jar",
    ".zip",
    ".rar",
    ".7z",
    ".iso",
    ".docm",
    ".xlsm",
    ".pptm",
)

_BUSINESS_TERMS = (
    "bank",
    "rekening",
    "transfer",
    "invoice",
    "pembayaran",
    "perusahaan",
    "rekrutmen",
    "hrd",
    "verifikasi akun",
    "tagihan",
    "kredit",
)


def _header(content: str, name: str) -> str:
    match = re.search(rf"(?im)^{re.escape(name)}:\s*(.+)$", content)
    return match.group(1).strip() if match else ""


def _split_address(value: str) -> tuple[str, str]:
    value = (value or "").strip()
    match = re.match(r"^(.*?)<([^>]+)>", value)
    if match:
        return match.group(1).strip().strip('"'), match.group(2).strip()
    address_match = _EMAIL_RE.search(value)
    return "", address_match.group(0) if address_match else ""


def _domain(address: str) -> str:
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[-1].strip().lower().rstrip(".")


def _official_for(brand: Brand, domain: str) -> bool:
    return any(
        domain == official or domain.endswith("." + official)
        for official in brand.domains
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
        code=f"email.{code}",
        indicator=indicator,
        explanation=explanation,
        category=category,
        weight=weight,
        severity=severity,
        module=MODULE,
        evidence=evidence[:120],
    )


_SENDER_DOMAIN_CHECKS = (
    (
        brand_impersonation_check,
        "sender_brand_impersonation",
        "brand_impersonation",
    ),
    (
        domain_similarity_check,
        "sender_domain_similarity",
        "domain",
    ),
)


def _sender_domain_findings(domain: str) -> list[Finding]:
    """Run lookalike checks on the sender domain (no DNS/network access).

    The sender domain is parsed with the shared URL parser and then checked by
    the existing ``checks.brand_impersonation`` and ``checks.domain_similarity``
    rules. Embedded links in the body use ``url_analysis`` instead, so the two
    URL engines never score the same indicator twice.
    """

    if not domain:
        return []
    try:
        parsed = parse_url(f"https://{domain}")
    except UrlValidationError:
        return [
            _finding(
                "sender_domain_invalid",
                "Domain pengirim tidak valid",
                (
                    "Domain pada alamat pengirim tidak dapat diparse sebagai "
                    "domain yang valid. Konten tetap dianalisis, tetapi "
                    "identitas pengirim tidak dapat diverifikasi dari teks."
                ),
                "sender",
                0,
                "info",
                domain[:120],
            )
        ]

    findings: list[Finding] = []
    for module, code, category in _SENDER_DOMAIN_CHECKS:
        for item in module.run(parsed):
            findings.append(
                Finding(
                    code=f"email.{code}",
                    indicator=item.name,
                    explanation=item.explanation,
                    category=category,
                    weight=item.weight,
                    severity=item.severity.lower(),
                    module=MODULE,
                    evidence=item.evidence[:120],
                    metadata={"group": item.group, "source": module.NAME},
                )
            )
    return findings


def build_email_content(
    sender: str = "", subject: str = "", body: str = ""
) -> str:
    """Compose structured email fields into canonical header + body text.

    Existing header parsing in this module reads ``From:`` and ``Subject:``
    lines, so structured input and pasted raw email share the same analysis
    path. Empty fields are omitted rather than written as empty headers.
    """

    lines: list[str] = []
    sender = (sender or "").strip()
    subject = (subject or "").strip()
    if sender:
        lines.append(f"From: {sender}")
    if subject:
        lines.append(f"Subject: {subject}")
    if lines:
        lines.append("")
    lines.append(body or "")
    return "\n".join(lines)


def _link_findings(content: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for match in _ANCHOR_RE.finditer(content):
        if len(findings) >= 3:
            return findings
        href = match.group(1).strip()
        visible = re.sub(r"<[^>]+>", " ", match.group(2))
        visible = re.sub(r"\s+", " ", visible).strip()
        if not href or not visible:
            continue

        parsed = urlparse(href if "://" in href else f"http://{href}")
        href_host = (parsed.hostname or "").lower().rstrip(".")
        if not href_host:
            continue

        visible_domains = [
            item.lower().rstrip(".") for item in _DOMAIN_RE.findall(visible)
        ]
        mismatch = False
        if visible_domains:
            mismatch = not any(
                domain == href_host
                or href_host.endswith("." + domain)
                or domain.endswith("." + href_host)
                for domain in visible_domains
            )

        if not mismatch:
            for brand in brands_in_text(normalize_text(visible)):
                if _official_for(brand, href_host):
                    continue
                mismatch = True
                break

        if not mismatch:
            continue

        key = (href_host, visible.lower())
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            _finding(
                "link_mismatch",
                "Teks tautan tidak sesuai tujuan",
                (
                    "Teks tautan menampilkan domain/brand yang berbeda dari "
                    "host tujuan. Pola ini sering dipakai untuk menyamarkan "
                    "tautan phishing, meskipun juga dapat muncul pada pelacak "
                    "atau redirect yang sah."
                ),
                "link_mismatch",
                16,
                "high",
                f"{visible[:40]} -> {href_host}",
            )
        )

    return findings


def analyze_email(content: str) -> list[Finding]:
    """Analyze pasted email headers/body and return explainable findings."""

    text = content or ""
    if not text.strip():
        return []

    findings: list[Finding] = []
    normalized = normalize_text(text)

    from_value = _header(text, "From")
    reply_to_value = _header(text, "Reply-To")
    subject = _header(text, "Subject")
    display_name, from_address = _split_address(from_value)
    _, reply_to_address = _split_address(reply_to_value)
    from_domain = _domain(from_address)
    reply_domain = _domain(reply_to_address)

    if from_value and not from_address:
        findings.append(
            _finding(
                "sender_malformed",
                "Alamat pengirim tidak dapat dikenali",
                (
                    "Header From ada, tetapi tidak memuat alamat email yang "
                    "dapat diparse. Identitas pengirim tidak dapat diverifikasi "
                    "dari teks."
                ),
                "sender",
                6,
                "low",
                from_value[:80],
            )
        )
    elif from_address and not _EMAIL_RE.fullmatch(from_address):
        findings.append(
            _finding(
                "sender_malformed",
                "Format alamat pengirim tidak lazim",
                (
                    "Alamat pengirim tidak mengikuti format email standar. "
                    "Periksa kembali melalui header email asli."
                ),
                "sender",
                6,
                "low",
                from_address[:80],
            )
        )

    sender_findings = _sender_domain_findings(from_domain)
    findings.extend(sender_findings)

    # Display-name impersonation: claimed brand but sender domain is not official.
    if from_domain:
        display_brands = brands_in_text(
            normalize_text(f"{display_name} {subject}")
        )
        has_host_brand = any(
            item.category == "brand_impersonation" for item in sender_findings
        )
        for brand in display_brands:
            if _official_for(brand, from_domain):
                continue
            if has_host_brand:
                break
            findings.append(
                _finding(
                    "display_name_impersonation",
                    f"Nama pengirim mengaku {brand.label} dari domain tidak resmi",
                    (
                        f"Nama tampilan/subjek menyebut {brand.label}, tetapi "
                        f"alamat pengirim menggunakan domain {from_domain} yang "
                        "bukan domain resmi brand tersebut. Verifikasi melalui "
                        "aplikasi atau situs resmi."
                    ),
                    "brand_impersonation",
                    20,
                    "high",
                    f"{brand.label} -> {from_domain}",
                )
            )
            break

    if from_domain in _FREEMAIL_DOMAINS:
        has_official_claim = bool(
            brands_in_text(normalize_text(f"{display_name} {subject}"))
        ) or any(
            term_positions(normalized, term) for term in _BUSINESS_TERMS
        )
        if has_official_claim:
            findings.append(
                _finding(
                    "freemail_sender",
                    "Pengirim layanan bisnis memakai email gratis",
                    (
                        "Email berasal dari layanan email gratis, tetapi "
                        "kontennya mengklaim urusan bank, pembayaran, atau "
                        "perusahaan. Institusi resmi umumnya memakai domain "
                        "sendiri."
                    ),
                    "sender",
                    12,
                    "medium",
                    from_domain,
                )
            )

    if from_domain and reply_domain and reply_domain != from_domain:
        findings.append(
            _finding(
                "reply_to_mismatch",
                "Alamat balasan berbeda dari pengirim",
                (
                    f"Header Reply-To menggunakan domain {reply_domain}, "
                    f"berbeda dari domain pengirim {from_domain}. Ini dapat "
                    "dipakai untuk mengalihkan balasan, tetapi juga lazim pada "
                    "mailing list yang sah."
                ),
                "header",
                12,
                "medium",
                f"{from_domain} != {reply_domain}",
            )
        )

    auth_failures: list[str] = []
    for match in _AUTH_HEADER_RE.finditer(text):
        name = match.group(1).lower()
        value = match.group(2)
        if name == "received-spf":
            verdict = value.split()[0].lower() if value.split() else ""
            if verdict in {"fail", "permerror", "softfail"}:
                auth_failures.append(f"spf={verdict}")
        for auth_match in re.finditer(
            r"\b(spf|dkim|dmarc)\s*=\s*(fail|softfail|permerror)\b",
            value,
            re.IGNORECASE,
        ):
            auth_failures.append(
                f"{auth_match.group(1).lower()}="
                f"{auth_match.group(2).lower()}"
            )
    if auth_failures:
        unique_failures = list(dict.fromkeys(auth_failures))
        findings.append(
            _finding(
                "authentication_failure",
                "Autentikasi email tidak lolos",
                (
                    "Header authentication menunjukkan kegagalan SPF/DKIM/"
                    "DMARC. Ini dapat menandakan pemalsuan pengirim, tetapi "
                    "juga bisa disebabkan konfigurasi server yang kurang tepat."
                ),
                "authentication",
                15,
                "high",
                ", ".join(unique_failures),
            )
        )

    findings.extend(_link_findings(text))

    if _PASSWORD_INPUT_RE.search(text):
        findings.append(
            _finding(
                "password_form",
                "Email berisi form permintaan password",
                (
                    "Konten email memuat input password. Layanan resmi umumnya "
                    "tidak meminta password melalui form di dalam email; buka "
                    "layanan langsung dari aplikasi/situs resmi."
                ),
                "credential",
                16,
                "high",
            )
        )

    attachment_names: list[str] = []
    for match in _ATTACHMENT_RE.finditer(text):
        name = next((group for group in match.groups() if group), "")
        lowered = name.lower()
        if any(
            lowered.endswith(extension)
            for extension in _RISKY_ATTACHMENT_EXTENSIONS
        ):
            attachment_names.append(name)
    if not attachment_names:
        for match in re.finditer(
            r"\b[\w.-]+\.(?:exe|apk|scr|msi|bat|cmd|js|vbs|jar|zip|rar|7z|iso|docm|xlsm|pptm)\b",
            text,
            re.IGNORECASE,
        ):
            attachment_names.append(match.group(0))
    if attachment_names:
        unique_names = list(dict.fromkeys(attachment_names))[:4]
        findings.append(
            _finding(
                "risky_attachment",
                "Lampiran/file berisiko",
                (
                    "Email menyebut atau melampirkan file dengan ekstensi yang "
                    "dapat menjalankan kode atau berisi arsip. Jangan membuka "
                    "lampiran dari pengirim yang belum terverifikasi."
                ),
                "attachment",
                16,
                "high",
                safe_evidence(unique_names),
            )
        )

    return findings
