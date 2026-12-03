"""Sample/preview data for UI development.

IMPORTANT: This data is dummy/sample data for interface preview only.
It is NOT produced by the ScamCheck detection engine.
"""

from datetime import datetime, timedelta


SAMPLE_NOTICE = (
    "Sample preview data - detection engine has not been implemented yet. "
    "Do not treat these results as real threat analysis."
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
            {"label": "Phishing URL", "value": 14, "color": "pink"},
            {"label": "Fake Banking", "value": 9, "color": "green"},
            {"label": "Delivery Scam", "value": 7, "color": "pink"},
            {"label": "E-Wallet Scam", "value": 4, "color": "green"},
            {"label": "Other", "value": 3, "color": "pink"},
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
                "name": "Fake Banking",
                "icon": "bank",
                "risk": "High",
                "summary": "Penipuan yang mengatasnamakan bank untuk mencuri data sensitif atau mengarahkan korban ke situs palsu.",
                "indicators": ["Urgensi blokir akun", "Link domain mirip bank", "Permintaan OTP/PIN/password"],
                "prevention": "Jangan klik link mencurigakan; verifikasi melalui kanal resmi bank." ,
            },
            {
                "name": "Delivery Scam",
                "icon": "package",
                "risk": "Medium",
                "summary": "Pesan palsu tentang paket tertahan/ongkir yang meminta pembayaran atau data pribadi.",
                "indicators": ["Biaya tambahan mendadak", "Link pelacakan asing", "Bahasa mendesak"],
                "prevention": "Cek resi hanya di aplikasi/website resmi ekspedisi.",
            },
            {
                "name": "E-Wallet Scam",
                "icon": "wallet",
                "risk": "High",
                "summary": "Penipuan mengatasnamakan e-wallet/promo saldo yang memancing klik link atau kode verifikasi.",
                "indicators": ["Promo tidak realistis", "Permintaan kode OTP", "Akun mengaku customer service palsu"],
                "prevention": "Jangan bagikan OTP; hubungi CS melalui aplikasi resmi.",
            },
            {
                "name": "Fake Job Vacancy",
                "icon": "briefcase",
                "risk": "Medium",
                "summary": "Lowongan kerja palsu yang meminta biaya pendaftaran atau data pribadi berlebihan.",
                "indicators": ["Biaya admin", "Proses rekrutmen terlalu cepat", "Email/domain tidak resmi"],
                "prevention": "Verifikasi perusahaan dan jangan bayar biaya rekrutmen.",
            },
            {
                "name": "Giveaway Scam",
                "icon": "gift",
                "risk": "Medium",
                "summary": "Hadiah/promo palsu untuk mengumpulkan data, mengarahkan ke phishing, atau meminta transfer.",
                "indicators": ["Hadiah besar tanpa syarat jelas", "Link pendek mencurigakan", "Permintaan data pribadi"],
                "prevention": "Cek akun resmi penyelenggara dan hindari link tidak terpercaya.",
            },
            {
                "name": "Government Impersonation",
                "icon": "shield",
                "risk": "High",
                "summary": "Penipuan mengatasnamakan instansi pemerintah untuk menekan korban dengan ancaman atau denda palsu.",
                "indicators": ["Ancaman hukum mendesak", "Permintaan transfer", "Dokumen/link tidak resmi"],
                "prevention": "Konfirmasi lewat kanal resmi instansi; jangan bereaksi pada tekanan.",
            },
        ],
    }


def build_sample_analysis(scan_type: str, content: str) -> dict:
    """Build a clearly-labeled sample analysis preview.

    This does NOT perform real detection. It only shapes UI preview data.
    """
    text = (content or "").strip()
    lowered = text.lower()
    score = 18
    findings = []

    if not text:
        findings.append("No input provided. This is an empty sample preview.")
    else:
        findings.append("Input received for preview display (not analyzed by detection engine).")

    # Simple preview heuristics ONLY for UI variation; explicitly not detection.
    if any(k in lowered for k in ["otp", "password", "pin", "urgent", "segera", "blokir"]):
        score += 35
        findings.append("Sample indicator: urgency/credential-related keywords detected in text.")
    if any(k in lowered for k in ["http://", "https://", "bit.ly", ".demo", "login"]):
        score += 25
        findings.append("Sample indicator: URL-like pattern present.")
    if scan_type == "email":
        findings.append("Sample indicator: email channel selected; sender/header analysis is not yet implemented.")
    if scan_type == "message":
        findings.append("Sample indicator: message channel selected; NLP scam pattern detection is not yet implemented.")
    if scan_type == "url":
        findings.append("Sample indicator: URL channel selected; domain/reputation checks are not yet implemented.")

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
            "This is a sample analysis preview for UI demonstration only. "
            "ScamCheck's real multi-layer detection engine has not been implemented yet, "
            "so no actual threat verdict is being made."
        ),
        "recommendations": [
            "Do not trust this preview as a real security decision.",
            "Verify suspicious links/messages through official channels.",
            "Never share OTP, PIN, password, or banking credentials.",
            "Wait for the detection engine implementation before using results operationally.",
        ],
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "id": "SC-PREVIEW-SAMPLE",
    }
