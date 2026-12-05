"""Report generation for ScamCheck.

:func:`generate_scan_report_pdf` builds a PDF from **one actual scan
result** -- the stored history record (or a fresh result object with the
same fields) -- so score, risk level, time, findings and recommendations
in the PDF match the analysis-result page and the history detail exactly.
No sample/preview data is used.

The legacy sample-preview PDF generator was removed after the report
route was rewired to actual stored scans (verified: no route, template or
test referenced it any more).
"""

from html import escape
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _pdf_text(value: object) -> str:
    """Plain, bounded string for PDF tables (missing values -> ``-``)."""

    text = "" if value is None else str(value)
    return text if text else "-"


def _scan_findings(analysis: dict) -> list[dict]:
    """Normalise findings from either result shape (HEAD / URL / stored)."""

    raw = analysis.get("findings") or analysis.get("indicators") or []
    normalized = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        normalized.append(
            {
                "indicator": item.get("indicator") or item.get("name") or "-",
                "severity": item.get("severity") or "low",
                "evidence": item.get("evidence") or "-",
                "explanation": item.get("explanation") or "-",
                "module": item.get("module") or "-",
            }
        )
    return normalized


def generate_scan_report_pdf(analysis: dict) -> bytes:
    """Generate a PDF report for a single actual scan result.

    Accepts a stored history record from ``get_scan()`` or a fresh result
    dict (URL ``scan_service`` shape or multi-channel shape). Missing
    optional fields degrade to ``-`` instead of failing. All user-derived
    text is HTML-escaped before it reaches ReportLab paragraphs.
    """

    if not isinstance(analysis, dict):
        analysis = {}
    findings = _scan_findings(analysis)
    recommendations = [
        str(item) for item in (analysis.get("recommendations") or []) if item
    ]
    type_label = (
        analysis.get("type_label")
        or {"url": "URL", "email": "Email", "message": "Pesan"}.get(
            str(analysis.get("scan_type") or "").lower(),
            str(analysis.get("scan_type") or "-").upper(),
        )
    )
    risk_level = analysis.get("risk_level") or "-"
    risk_label = analysis.get("risk_label") or risk_level
    risk_score = analysis.get("risk_score")
    score_text = f"{risk_score}/100" if risk_score is not None else "-"
    engine = " ".join(
        part
        for part in [
            str(analysis.get("engine") or "").strip(),
            (
                f"v{analysis['engine_version']}"
                if analysis.get("engine_version")
                else ""
            ),
        ]
        if part
    ) or "-"
    content = (
        analysis.get("content")
        or analysis.get("scanned_url")
        or analysis.get("normalized_url")
        or ""
    )

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
        title=f"ScamCheck Report {_pdf_text(analysis.get('id'))}",
    )
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            name="SCHeading",
            parent=styles["Heading1"],
            textColor=colors.HexColor("#111111"),
            spaceAfter=12,
        )
    )
    styles.add(
        ParagraphStyle(name="SCBody", parent=styles["Normal"], spaceAfter=8, leading=14)
    )
    styles.add(
        ParagraphStyle(name="SCSmall", parent=styles["Normal"], spaceAfter=6, leading=12)
    )
    styles.add(
        ParagraphStyle(
            name="SCNotice",
            parent=styles["Normal"],
            textColor=colors.HexColor("#B00020"),
            spaceAfter=10,
            leading=13,
        )
    )
    cell = ParagraphStyle(
        name="SCCell", parent=styles["Normal"], fontSize=9, leading=12
    )

    def para(value: object) -> Paragraph:
        return Paragraph(escape(_pdf_text(value)), cell)

    story = []
    story.append(Paragraph("ScamCheck - Laporan Hasil Pemindaian", styles["SCHeading"]))
    story.append(
        Paragraph(
            f"ID Hasil: {escape(_pdf_text(analysis.get('id')))} &middot; "
            f"Waktu pemindaian: {escape(_pdf_text(analysis.get('generated_at')))}",
            styles["SCBody"],
        )
    )
    story.append(
        Paragraph(
            "<b>Catatan:</b> Laporan ini dibuat dari hasil pemindaian aktual "
            "yang sama dengan halaman hasil analisis. Skor bersifat indikatif "
            "dari aturan statis dan bukan jaminan bahwa konten aman atau "
            "berbahaya. Data sensitif telah disamarkan bila berasal dari riwayat.",
            styles["SCNotice"],
        )
    )

    summary_rows = [
        [para("Field"), para("Nilai")],
        [para("ID Hasil"), para(analysis.get("id"))],
        [para("Jenis Pemindaian"), para(type_label)],
        [para("Waktu Pemindaian"), para(analysis.get("generated_at"))],
        [para("Engine Analisis"), para(engine)],
        [para("Skor Risiko"), para(score_text)],
        [para("Tingkat Risiko"), para(f"{risk_level} ({risk_label})")],
        [para("Jumlah Indikator"), para(len(findings))],
    ]
    summary_table = Table(summary_rows, colWidths=[5 * cm, 10 * cm])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#202020")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F5F5F5")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#999999")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(Paragraph("Ringkasan Pemindaian", styles["Heading2"]))
    story.append(summary_table)
    story.append(Spacer(1, 0.4 * cm))

    story.append(Paragraph("Konten yang Dipindai", styles["Heading2"]))
    story.append(Paragraph(escape(_pdf_text(content)), styles["SCBody"]))

    story.append(Paragraph("Penjelasan Analisis", styles["Heading2"]))
    story.append(
        Paragraph(escape(_pdf_text(analysis.get("explanation"))), styles["SCBody"])
    )

    story.append(Paragraph("Indikator Terdeteksi", styles["Heading2"]))
    if findings:
        finding_rows = [
            [para("#"), para("Indikator"), para("Severity"), para("Bukti"), para("Penjelasan")]
        ]
        for index, finding in enumerate(findings, start=1):
            finding_rows.append(
                [
                    para(index),
                    para(finding["indicator"]),
                    para(finding["severity"]),
                    para(finding["evidence"]),
                    para(finding["explanation"]),
                ]
            )
        findings_table = Table(
            finding_rows, colWidths=[0.8 * cm, 3.4 * cm, 2.0 * cm, 3.4 * cm, 5.4 * cm]
        )
        findings_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#202020")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#999999")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#EFEFEF")]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(findings_table)
    else:
        story.append(
            Paragraph(
                "Tidak ada indikator risiko yang terdeteksi pada pemindaian ini.",
                styles["SCBody"],
            )
        )
    story.append(Spacer(1, 0.4 * cm))

    story.append(Paragraph("Rekomendasi Keamanan", styles["Heading2"]))
    if recommendations:
        for recommendation in recommendations:
            story.append(
                Paragraph(f"&bull; {escape(recommendation)}", styles["SCSmall"])
            )
    else:
        story.append(
            Paragraph(
                "Tidak ada rekomendasi khusus. Tetap verifikasi melalui kanal resmi.",
                styles["SCBody"],
            )
        )

    disclaimer = analysis.get("disclaimer") or (
        "Analisis statis berbasis aturan tanpa membuka tautan, mengeksekusi "
        "lampiran, atau mengirim konten ke layanan eksternal."
    )
    story.append(Spacer(1, 0.4 * cm))
    story.append(Paragraph("Batasan", styles["Heading2"]))
    story.append(Paragraph(escape(str(disclaimer)), styles["SCSmall"]))

    doc.build(story)
    return buffer.getvalue()
