"""Risk scoring for explainable detection results.

The score is built from the highest weight in each signal category, not from a
raw sum of every finding. This prevents overlapping rules (for example a keyword
rule and a social-engineering rule describing the same credential request) from
inflating the score, and it makes a single indicator insufficient to reach High.
"""

from __future__ import annotations

from .models import Finding, RiskAssessment


MEDIUM_THRESHOLD = 20
HIGH_THRESHOLD = 60

CATEGORY_LABELS = {
    "credential": "Kredensial sensitif",
    "threat": "Ancaman akun",
    "payment": "Pembayaran/transfer",
    "prize": "Hadiah/undian",
    "job": "Lowongan kerja",
    "delivery": "Pengiriman paket",
    "investment": "Investasi",
    "loan": "Pinjaman",
    "personal_data": "Data pribadi",
    "contact": "Kontak",
    "brand_impersonation": "Penyamaran brand",
    "domain": "Domain",
    "url_obfuscation": "Obfuscation URL",
    "url_structure": "Struktur URL",
    "url_content": "Konten URL",
    "transport": "Transportasi data",
    "payload": "File berisiko",
    "internal_target": "Alamat internal",
    "header": "Header email",
    "sender": "Pengirim email",
    "authentication": "Autentikasi email",
    "link_mismatch": "Ketidaksesuaian tautan",
    "attachment": "Lampiran",
    "secrecy": "Permintaan kerahasiaan",
    "urgency": "Urgensi",
    "impersonation": "Klaim otoritas",
    "too_good": "Janji berlebihan",
    "scarcity": "Kelangkaan",
    "remote_access": "Akses jarak jauh",
    "government": "Instansi pemerintah",
    "romance": "Romance",
    "format": "Format pesan",
    "link": "Tautan",
    "invalid_input": "Input tidak valid",
}

CATEGORY_RECOMMENDATIONS = {
    "credential": "Jangan pernah membagikan OTP, PIN, password, atau kode verifikasi melalui pesan, telepon, atau tautan.",
    "threat": "Jangan panik menghadapi ancaman blokir/denda. Tutup pesan dan hubungi layanan resmi melalui aplikasi/website resmi.",
    "payment": "Jangan mentransfer uang ke rekening yang belum diverifikasi melalui kanal resmi.",
    "prize": "Hadiah resmi tidak meminta biaya, pajak, atau data sensitif melalui pesan tak diminta.",
    "job": "Lowongan resmi tidak memungut biaya pendaftaran atau deposit dari pelamar.",
    "delivery": "Lacak paket hanya melalui aplikasi atau situs resmi kurir, bukan tautan dari pesan.",
    "investment": "Waspadai janji keuntungan pasti atau tanpa risiko; verifikasi izin layanan keuangan.",
    "loan": "Pinjaman resmi tidak meminta pembayaran biaya di muka melalui rekening pribadi.",
    "personal_data": "Jangan mengirim KTP, selfie, NIK, atau data pribadi lain tanpa verifikasi tujuan.",
    "contact": "Verifikasi nomor/kontak melalui sumber resmi; jangan mengandalkan kontak dari pesan.",
    "brand_impersonation": "Periksa ejaan domain dan akses layanan langsung dari aplikasi/situs resmi.",
    "domain": "Periksa kembali domain tujuan sebelum membuka tautan atau memasukkan data.",
    "url_obfuscation": "Hindari membuka tautan yang menyembunyikan tujuan; salin dan periksa domainnya dengan hati-hati.",
    "url_structure": "Struktur URL tidak lazim. Buka layanan melalui alamat resmi yang Anda ketik sendiri.",
    "url_content": "Jangan memasukkan data pada halaman yang dibuka dari tautan tak terverifikasi.",
    "transport": "Jangan mengirim data sensitif melalui halaman HTTP tanpa enkripsi.",
    "payload": "Jangan membuka atau menjalankan file dari pengirim yang belum terverifikasi.",
    "internal_target": "URL menunjuk alamat internal/privat. ScamCheck tidak mengaksesnya; jangan jalankan tautan tersebut.",
    "header": "Periksa kembali alamat pengirim dan balasan melalui header email resmi.",
    "sender": "Verifikasi pengirim melalui domain resmi perusahaan/instansi.",
    "authentication": "Email gagal autentikasi. Perlakukan dengan hati-hati dan verifikasi melalui kanal resmi.",
    "link_mismatch": "Jangan mengklik tautan yang teks dan tujuan sebenarnya tidak sama.",
    "attachment": "Jangan membuka lampiran berisiko dari pengirim yang belum terverifikasi.",
    "secrecy": "Permintaan merahasiakan percakapan dari bank/pihak lain adalah tanda manipulasi.",
    "urgency": "Jangan bertindak karena tekanan waktu. Verifikasi terlebih dahulu melalui kanal resmi.",
    "impersonation": "Klaim otoritas dapat dipalsukan. Hubungi instansi melalui nomor/website resmi.",
    "too_good": "Janji keuntungan pasti/tanpa risiko perlu diverifikasi dan sering merupakan indikator penipuan.",
    "scarcity": "Tekanan kelangkaan bukan alasan untuk melewati verifikasi.",
    "remote_access": "Jangan pasang aplikasi akses jarak jauh atau berbagi layar atas permintaan pihak tak dikenal.",
    "government": "Instansi pemerintah resmi tidak menagih denda/transfer melalui pesan pribadi.",
    "romance": "Jangan mengirim uang kepada kenalan online yang belum terverifikasi.",
    "format": "Format pesan yang menekan bukan bukti penipuan, tetapi tetap verifikasi isinya.",
    "link": "Periksa domain tautan sebelum membuka atau memasukkan data.",
}

BASE_RECOMMENDATIONS = (
    "Gunakan hasil ini sebagai indikator awal, bukan kepastian bahwa konten aman atau penipuan.",
    "Verifikasi melalui aplikasi atau situs resmi yang Anda buka sendiri, bukan melalui tautan/kontak dari pesan.",
)


def _level_for(score: int) -> str:
    if score >= HIGH_THRESHOLD:
        return "High"
    if score >= MEDIUM_THRESHOLD:
        return "Medium"
    return "Low"


def _diversity_bonus(category_weights: dict[str, int]) -> int:
    strong = [weight for weight in category_weights.values() if weight >= 10]
    if len(strong) >= 7:
        return 10
    if len(strong) >= 5:
        return 8
    if len(strong) >= 3:
        return 5
    return 0


def _build_explanation(
    score: int, level: str, category_weights: dict[str, int]
) -> str:
    if not category_weights:
        return (
            "Tidak ada indikator risiko yang terdeteksi oleh aturan saat ini. "
            "Ini bukan jaminan bahwa konten aman; tetap verifikasi melalui kanal "
            "resmi jika ada keraguan."
        )
    ordered = sorted(
        category_weights.items(), key=lambda item: item[1], reverse=True
    )
    labels = [
        CATEGORY_LABELS.get(category, category)
        for category, _ in ordered[:4]
    ]
    level_text = {"High": "tinggi", "Medium": "sedang", "Low": "rendah"}[level]
    return (
        f"Skor risiko {score}/100 termasuk kategori {level_text}. "
        f"Skor dihitung dari indikator pada kategori: {', '.join(labels)}. "
        "Indikator dalam kategori yang sama tidak dihitung berulang, dan satu "
        "indikator saja tidak cukup untuk mencapai kategori High. Hasil ini "
        "bersifat indikatif dan bukan kepastian bahwa konten adalah penipuan."
    )


def _build_recommendations(category_weights: dict[str, int]) -> list[str]:
    recommendations: list[str] = []
    for category, _ in sorted(
        category_weights.items(), key=lambda item: item[1], reverse=True
    ):
        recommendation = CATEGORY_RECOMMENDATIONS.get(category)
        if not recommendation or recommendation in recommendations:
            continue
        recommendations.append(recommendation)
    for recommendation in BASE_RECOMMENDATIONS:
        if recommendation not in recommendations:
            recommendations.append(recommendation)
    return recommendations[:8]


def assess_risk(findings: list[Finding]) -> RiskAssessment:
    """Turn findings into a Low/Medium/High risk assessment."""

    category_weights: dict[str, int] = {}
    for finding in findings:
        if finding.weight <= 0:
            continue
        current = category_weights.get(finding.category, 0)
        if finding.weight > current:
            category_weights[finding.category] = finding.weight

    base_score = sum(category_weights.values())
    score = min(100, base_score + _diversity_bonus(category_weights))
    level = _level_for(score)

    category_scores = [
        {
            "category": category,
            "label": CATEGORY_LABELS.get(category, category),
            "score": weight,
            "severity": (
                "high" if weight >= 18 else "medium" if weight >= 10 else "low"
            ),
        }
        for category, weight in sorted(
            category_weights.items(), key=lambda item: (-item[1], item[0])
        )
    ]

    return RiskAssessment(
        score=score,
        level=level,
        category_scores=category_scores,
        explanation=_build_explanation(score, level, category_weights),
        recommendations=_build_recommendations(category_weights),
    )
