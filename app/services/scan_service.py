"""Service layer for URL scanning.

The service converts engine output into a stable result contract consumed by
the HTML analysis page and the JSON API. It contains no Flask-specific code so
the detection flow can be tested independently.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime
from uuid import uuid4

from app.detection import UrlValidationError, analyze_url


logger = logging.getLogger(__name__)

ENGINE_VERSION = "1.0.0"

_USERINFO_PATTERN = re.compile(
    r"^((?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//)?([^/?#@\s]*)@"
)

LIMITATIONS = (
    "Analisis dilakukan secara statis tanpa mengunjungi URL atau mengeksekusi konten.",
    "Reputasi domain, sertifikat, dan isi halaman tidak diperiksa.",
    "Tidak ada URL yang dikirim ke layanan eksternal.",
    "Hasil dapat mengandung false positive atau false negative.",
    "Hasil analisis bukan jaminan bahwa sebuah URL aman atau berbahaya.",
)


def _new_id() -> str:
    return f"SC-{datetime.now():%Y%m%d}-{uuid4().hex[:6].upper()}"


def _preview(raw: str) -> str:
    text = raw.strip() if isinstance(raw, str) else ""
    # Invalid inputs bypass the parser, so redact credentials here as well.
    text = _USERINFO_PATTERN.sub(
        lambda match: f"{match.group(1) or ''}[redacted]@",
        text,
    )
    if len(text) > 300:
        return f"{text[:300]}..."
    return text


def _base_result(
    scan_type: str,
    analysis_status: str,
    status_label: str,
    content: str = "",
    is_valid: bool = False,
) -> dict:
    return {
        "id": _new_id(),
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "engine": "ScamCheck Static URL Engine",
        "engine_version": ENGINE_VERSION,
        "scan_type": scan_type,
        "analysis_status": analysis_status,
        "status_label": status_label,
        "is_valid": is_valid,
        "content": content,
        "scanned_url": content,
        "normalized_url": None,
        "risk_score": None,
        "risk_level": None,
        "risk_class": "invalid",
        "risk_label": None,
        "indicator_count": 0,
        "indicators": [],
        "checks": [],
        "group_scores": {},
        "score_breakdown": [],
        "explanation": "",
        "recommendations": [],
        "limitations": list(LIMITATIONS),
        "error_code": None,
        "error_message": None,
    }


def _completed_explanation(scored: dict, indicators: list[dict]) -> str:
    if not indicators:
        return (
            "URL berhasil divalidasi dan tidak ada indikator mencurigakan yang "
            "terdeteksi pada sembilan pemeriksaan statis. Skor risiko 0/100 (Low). "
            "Hasil ini tidak menjamin bahwa URL benar-benar aman."
        )

    active_groups = [
        f"{item['label']} {item['score']}/{item['cap']}"
        for item in scored["score_breakdown"]
        if item["score"] > 0
    ]
    names = ", ".join(indicator["name"] for indicator in indicators[:4])
    if len(indicators) > 4:
        names += f", dan {len(indicators) - 4} indikator lainnya"

    capped = sum(1 for indicator in indicators if indicator["capped"])
    cap_note = ""
    if capped:
        cap_note = (
            " Beberapa indikator berada dalam kelompok yang sama dan kontribusinya "
            "dibatasi agar tidak dihitung berulang."
        )

    return (
        f"Skor risiko {scored['score']}/100 ({scored['risk_label']}) dihitung dari "
        f"{len(indicators)} indikator. Kontribusi per kelompok: "
        f"{'; '.join(active_groups)}. Indikator utama: {names}.{cap_note}"
    )


def _recommendations(level: str, indicators: list[dict]) -> list[str]:
    if level == "High":
        recommendations = [
            "Jangan membuka URL sampai sumbernya diverifikasi melalui kanal resmi.",
            "Hubungi organisasi terkait melalui aplikasi atau nomor resmi, bukan tautan yang dikirim.",
            "Jangan memasukkan OTP, PIN, password, atau data kartu pada halaman yang dituju.",
            "Laporkan dan blokir URL tersebut jika diterima melalui pesan atau email.",
        ]
    elif level == "Medium":
        recommendations = [
            "Verifikasi domain dan sumber pesan sebelum membuka URL.",
            "Hindari login atau memasukkan data pribadi sampai identitas situs dipastikan.",
            "Buka layanan resmi melalui bookmark atau aplikasi resmi, bukan tautan ini.",
            "Periksa kembali indikator yang terdeteksi dan konteks pesan asal.",
        ]
    else:
        recommendations = [
            "Tetap verifikasi sumber URL meskipun tidak ada indikator mencurigakan.",
            "Gunakan bookmark atau alamat resmi untuk mengakses layanan penting.",
            "Jangan pernah membagikan OTP, PIN, password, atau kredensial perbankan.",
        ]
        if indicators:
            recommendations.insert(
                0,
                "Periksa indikator ringan yang terdeteksi sebelum memutuskan untuk membuka URL.",
            )

    recommendations.append(
        "Hasil analisis statis bukan jaminan mutlak; gunakan pertimbangan keamanan tambahan."
    )
    return recommendations


def _completed_result(engine_result: dict) -> dict:
    parsed = engine_result["parsed"]
    scored = engine_result["scored"]
    indicators = []
    for indicator in scored["indicators"]:
        item = dict(indicator)
        item["status"] = "detected"
        indicators.append(item)

    result = _base_result(
        scan_type="url",
        analysis_status="completed",
        status_label="Selesai",
        content=parsed.display_url,
        is_valid=True,
    )
    result.update(
        {
            # Compatibility flags shared with the multi-channel result shape
            # so this single object can be rendered, returned by the API and
            # persisted to history without re-running another engine.
            "valid": True,
            "risk_assessed": True,
            "normalized_url": parsed.display_url,
            "input_was_normalized": not parsed.scheme_explicit,
            "risk_score": scored["score"],
            "risk_level": scored["level"],
            "risk_class": scored["risk_class"],
            "risk_label": scored["risk_label"],
            "indicator_count": len(indicators),
            "indicators": indicators,
            "checks": engine_result["checks"],
            "group_scores": scored["group_scores"],
            "score_breakdown": scored["score_breakdown"],
            "explanation": _completed_explanation(scored, indicators),
            "recommendations": _recommendations(scored["level"], indicators),
        }
    )
    return result


def _invalid_result(raw: str, code: str, message: str) -> dict:
    result = _base_result(
        scan_type="url",
        analysis_status="invalid",
        status_label="Input tidak valid",
        content=_preview(raw),
    )
    result.update(
        {
            "risk_class": "invalid",
            "error_code": code,
            "error_message": message,
            "explanation": (
                f"{message} Tidak ada skor risiko yang dihitung karena input belum "
                "dapat dianalisis sebagai URL."
            ),
            "recommendations": [
                "Masukkan URL lengkap, misalnya https://example.com/login.",
                "Gunakan hanya skema http:// atau https://.",
                "Hapus spasi, karakter kontrol, dan karakter yang tidak valid.",
                "Jangan menyertakan password atau OTP di dalam URL.",
            ],
        }
    )
    return result


def _error_result(raw: str) -> dict:
    result = _base_result(
        scan_type="url",
        analysis_status="error",
        status_label="Gagal dianalisis",
        content=_preview(raw),
    )
    result.update(
        {
            "risk_class": "error",
            "error_code": "internal_error",
            "error_message": (
                "Terjadi kesalahan internal saat menganalisis URL. Tidak ada "
                "kesimpulan risiko yang dibuat."
            ),
            "explanation": (
                "Proses analisis tidak dapat diselesaikan. Tidak ada skor risiko "
                "yang dibuat agar pengguna tidak menerima hasil yang menyesatkan."
            ),
            "recommendations": [
                "Coba lagi dengan URL yang sama.",
                "Jika masalah berulang, periksa log aplikasi dan pastikan dependensi terpasang.",
                "Gunakan pemeriksaan manual melalui kanal resmi untuk sementara.",
            ],
        }
    )
    return result


def build_unavailable_analysis(scan_type: str) -> dict:
    """Return a clear result for an unrecognised scan type.

    Used when ``scan_type`` is not one of ``url`` / ``email`` / ``message``;
    the request is rejected (HTTP 400) instead of being silently analysed as
    a different channel.
    """

    requested = (scan_type or "").strip().lower() or "-"
    result = _base_result(
        scan_type=requested,
        analysis_status="unavailable",
        status_label="Jenis pemindaian tidak dikenal",
    )
    result.update(
        {
            "risk_class": "neutral",
            "explanation": (
                f"Jenis pemindaian '{requested}' tidak dikenal. "
                "Jenis yang didukung adalah URL, Email, dan Pesan."
            ),
            "recommendations": [
                "Pilih jenis pemindaian URL, Email, atau Pesan pada Threat Scanner.",
                "Jangan menganggap konten sudah dianalisis dengan jenis yang tidak dikenal.",
                "Periksa kembali nilai scan_type yang dikirim oleh klien/API.",
            ],
        }
    )
    return result


def analyze_url_input(raw: str) -> dict:
    """Validate and analyze a URL, returning a result suitable for UI/JSON."""

    raw_text = raw if isinstance(raw, str) else ""
    try:
        engine_result = analyze_url(raw_text)
    except UrlValidationError as exc:
        return _invalid_result(raw_text, exc.code, exc.message)
    except Exception:
        logger.exception("Unexpected URL analysis failure")
        return _error_result(raw_text)

    return _completed_result(engine_result)


__all__ = [
    "LIMITATIONS",
    "analyze_url_input",
    "build_unavailable_analysis",
]
