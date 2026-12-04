"""Sample data for dashboard, history, intelligence, and reports.

This data is dummy/sample data for interface preview only. It is not produced by
the static URL detection engine and is not used by the URL scanner flow.
"""

from datetime import datetime, timedelta


SAMPLE_NOTICE = (
    "Data sampel/pratinjau untuk dashboard, history, intelligence, dan laporan. "
    "Detection Engine berbasis aturan sudah aktif di halaman Scanner; data pada "
    "halaman ini bukan hasil scan nyata. Jangan anggap data sampel ini sebagai "
    "analisis ancaman nyata."
)


def get_dashboard_data() -> dict:
    now = datetime.now()
    recent = [
        {
            "id": "SC-SAMPLE-001",
            "type": "URL",
            "target": "http://example-login-secure[.]demo",
            "risk_level": "High",
            "score": 86,
            "date": (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M"),
            "status": "Flagged",
        },
        {
            "id": "SC-SAMPLE-002",
            "type": "Email",
            "target": "promo-bank-alert@sample.demo",
            "risk_level": "Medium",
            "score": 58,
            "date": (now - timedelta(hours=5)).strftime("%Y-%m-%d %H:%M"),
            "status": "Review",
        },
        {
            "id": "SC-SAMPLE-003",
            "type": "Message",
            "target": "Paket Anda tertahan... (sample)",
            "risk_level": "Low",
            "score": 21,
            "date": (now - timedelta(days=1)).strftime("%Y-%m-%d %H:%M"),
            "status": "Safe",
        },
        {
            "id": "SC-SAMPLE-004",
            "type": "URL",
            "target": "https://official-domain.example",
            "risk_level": "Safe",
            "score": 8,
            "date": (now - timedelta(days=2)).strftime("%Y-%m-%d %H:%M"),
            "status": "Safe",
        },
    ]
    return {
        "sample_notice": SAMPLE_NOTICE,
        "stats": {
            "total_scans": 128,
            "threats_detected": 37,
            "safe_scans": 91,
            "active_channels": 3,
        },
        "recent_scans": recent,
        "threat_stats": [
            {"label": "URL Phishing", "value": 14, "color": "pink"},
            {"label": "Perbankan Palsu", "value": 9, "color": "green"},
            {"label": "Scam Pengiriman", "value": 7, "color": "pink"},
            {"label": "Scam E-Wallet", "value": 4, "color": "green"},
            {"label": "Lainnya", "value": 3, "color": "pink"},
        ],
    }


def get_history_data() -> dict:
    now = datetime.now()
    items = []
    templates = [
        ("URL", "http://secure-update-account[.]sample", "High", 91, "Flagged"),
        ("Email", "undian-resmi@sample-mail.demo", "High", 84, "Flagged"),
        ("Message", "Verifikasi OTP sekarang... (sample)", "High", 89, "Flagged"),
        ("URL", "https://promo-check.example", "Medium", 62, "Review"),
        ("Email", "hr-recruitment@sample-job.demo", "Medium", 55, "Review"),
        ("Message", "Pesanan COD belum dibayar (sample)", "Medium", 48, "Review"),
        ("URL", "https://news.example/article", "Low", 24, "Safe"),
        ("Email", "newsletter@trusted.example", "Safe", 10, "Safe"),
        ("Message", "Meeting pindah jam 3 (sample)", "Safe", 6, "Safe"),
        ("URL", "http://wallet-bonus-claim[.]sample", "High", 78, "Flagged"),
    ]
    for i, (itype, target, risk, score, status) in enumerate(templates):
        items.append(
            {
                "id": f"SC-SAMPLE-{i+101:03d}",
                "type": itype,
                "target": target,
                "risk_level": risk,
                "score": score,
                "date": (now - timedelta(days=i, hours=i * 2)).strftime("%Y-%m-%d %H:%M"),
                "status": status,
            }
        )
    return {"sample_notice": SAMPLE_NOTICE, "items": items}


def get_intelligence_data() -> dict:
    return {
        "sample_notice": SAMPLE_NOTICE,
        "categories": [
            {
                "name": "Perbankan Palsu",
                "icon": "bank",
                "risk": "High",
                "summary": "Penipuan yang mengatasnamakan bank untuk mencuri data sensitif atau mengarahkan korban ke situs palsu.",
                "indicators": ["Urgensi blokir akun", "Link domain mirip bank", "Permintaan OTP/PIN/password"],
                "prevention": "Jangan klik link mencurigakan; verifikasi melalui kanal resmi bank." ,
            },
            {
                "name": "Scam Pengiriman",
                "icon": "package",
                "risk": "Medium",
                "summary": "Pesan palsu tentang paket tertahan/ongkir yang meminta pembayaran atau data pribadi.",
                "indicators": ["Biaya tambahan mendadak", "Link pelacakan asing", "Bahasa mendesak"],
                "prevention": "Cek resi hanya di aplikasi/website resmi ekspedisi.",
            },
            {
                "name": "Scam E-Wallet",
                "icon": "wallet",
                "risk": "High",
                "summary": "Penipuan mengatasnamakan e-wallet/promo saldo yang memancing klik link atau kode verifikasi.",
                "indicators": ["Promo tidak realistis", "Permintaan kode OTP", "Akun mengaku customer service palsu"],
                "prevention": "Jangan bagikan OTP; hubungi CS melalui aplikasi resmi.",
            },
            {
                "name": "Lowongan Kerja Palsu",
                "icon": "briefcase",
                "risk": "Medium",
                "summary": "Lowongan kerja palsu yang meminta biaya pendaftaran atau data pribadi berlebihan.",
                "indicators": ["Biaya admin", "Proses rekrutmen terlalu cepat", "Email/domain tidak resmi"],
                "prevention": "Verifikasi perusahaan dan jangan bayar biaya rekrutmen.",
            },
            {
                "name": "Scam Hadiah",
                "icon": "gift",
                "risk": "Medium",
                "summary": "Hadiah/promo palsu untuk mengumpulkan data, mengarahkan ke phishing, atau meminta transfer.",
                "indicators": ["Hadiah besar tanpa syarat jelas", "Link pendek mencurigakan", "Permintaan data pribadi"],
                "prevention": "Cek akun resmi penyelenggara dan hindari link tidak terpercaya.",
            },
            {
                "name": "Penyamaran Instansi Pemerintah",
                "icon": "shield",
                "risk": "High",
                "summary": "Penipuan mengatasnamakan instansi pemerintah untuk menekan korban dengan ancaman atau denda palsu.",
                "indicators": ["Ancaman hukum mendesak", "Permintaan transfer", "Dokumen/link tidak resmi"],
                "prevention": "Konfirmasi lewat kanal resmi instansi; jangan bereaksi pada tekanan.",
            },
        ],
    }


def build_sample_analysis(scan_type: str, content: str) -> dict:
    """Build a legacy preview analysis for non-URL channels.

    LEGACY / UNUSED: the scanner now calls ``app.detection.analyze`` /
    ``app.services.scan_service.analyze_url_input``. This helper is kept only
    for reference and must not be wired back into the scan route, as it
    fabricates demo findings instead of running detection.

    This does NOT perform real detection. It only shapes UI preview data.
    The URL scanner no longer uses this function; it remains available for
    previews that are explicitly outside the completed scanner flow.
    """
    text = (content or "").strip()
    lowered = text.lower()
    score = 18
    findings = []

    if not text:
        findings.append("Tidak ada input yang diberikan. Ini adalah pratinjau sampel kosong.")
    else:
        findings.append("Input diterima untuk ditampilkan di pratinjau (bukan hasil Detection Engine URL).")

    # Simple preview heuristics ONLY for UI variation; explicitly not detection.
    if any(k in lowered for k in ["otp", "password", "pin", "urgent", "segera", "blokir"]):
        score += 35
        findings.append("Indikator sampel: kata kunci terkait urgensi/kredensial terdeteksi dalam teks.")
    if any(k in lowered for k in ["http://", "https://", "bit.ly", ".demo", "login"]):
        score += 25
        findings.append("Indikator sampel: pola seperti URL terdeteksi.")
    if scan_type == "email":
        findings.append("Indikator sampel: kanal email dipilih; analisis pengirim/header belum diimplementasikan.")
    if scan_type == "message":
        findings.append("Indikator sampel: kanal pesan dipilih; deteksi pola scam berbasis NLP belum diimplementasikan.")
    if scan_type == "url":
        findings.append("Indikator sampel: kanal URL dipilih; gunakan endpoint Threat Scanner untuk analisis nyata.")

    score = max(0, min(100, score))
    if score >= 70:
        level = "High"
        level_class = "danger"
    elif score >= 40:
        level = "Medium"
        level_class = "warning"
    elif score >= 20:
        level = "Low"
        level_class = "low"
    else:
        level = "Safe"
        level_class = "safe"

    return {
        "sample_notice": SAMPLE_NOTICE,
        "is_sample": True,
        "scan_type": scan_type,
        "content": text,
        "risk_score": score,
        "risk_level": level,
        "risk_class": level_class,
        "findings": findings,
        "explanation": (
            "Ini adalah pratinjau analisis sampel hanya untuk demonstrasi UI. "
            "Endpoint URL Scanner tidak memakai data ini; hasil URL berasal dari "
            "Detection Engine statis."
        ),
        "recommendations": [
            "Jangan percaya pratinjau ini sebagai keputusan keamanan yang nyata.",
            "Verifikasi link atau pesan mencurigakan melalui kanal resmi.",
            "Jangan pernah membagikan OTP, PIN, password, atau kredensial perbankan.",
            "Gunakan Threat Scanner URL untuk analisis URL statis yang sebenarnya.",
        ],
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "id": "SC-PREVIEW-SAMPLE",
    }
