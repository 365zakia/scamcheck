"""Sample report generation for ScamCheck.

Generates a simple PDF summary using sample/preview data only.
"""

from io import BytesIO
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_sample_report_pdf(dashboard_data: dict, history_data: dict) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=2 * cm, leftMargin=2 * cm, topMargin=2 * cm, bottomMargin=2 * cm)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SCHeading", parent=styles["Heading1"], textColor=colors.HexColor("#111111"), spaceAfter=12))
    styles.add(ParagraphStyle(name="SCBody", parent=styles["Normal"], spaceAfter=8, leading=14))
    styles.add(ParagraphStyle(name="SCNotice", parent=styles["Normal"], textColor=colors.HexColor("#B00020"), spaceAfter=10, leading=13))

    story = []
    story.append(Paragraph("ScamCheck - Laporan Pemindaian Sampel (Pratinjau)", styles["SCHeading"]))
    story.append(Paragraph(f"Dibuat: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles["SCBody"]))
    story.append(Paragraph(
        "<b>PENTING:</b> Statistik ringkasan pada laporan ini memakai data SAMPEL. "
        "Riwayat pemindaian diambil dari database hasil pemindaian tersimpan. "
        "Threat Scanner URL memakai Detection Engine statis, tetapi laporan ini "
        "bukan hasil scan nyata tunggal dan jangan digunakan sebagai asesmen ancaman.",
        styles["SCNotice"],
    ))

    stats = dashboard_data.get("stats", {})
    stat_table = Table([
        ["Metrik", "Nilai (Sampel)"],
        ["Total pemindaian", str(stats.get("total_scans", "-"))],
        ["Ancaman terdeteksi", str(stats.get("threats_detected", "-"))],
        ["Pemindaian aman", str(stats.get("safe_scans", "-"))],
        ["Kanal aktif", str(stats.get("active_channels", "-"))],
    ], colWidths=[8 * cm, 7 * cm])
    stat_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#202020")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F5F5F5")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#999999")),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(Paragraph("Statistik Ringkasan", styles["Heading2"]))
    story.append(stat_table)
    story.append(Spacer(1, 0.5 * cm))

    story.append(Paragraph("Riwayat Pemindaian Terbaru (Tersimpan)", styles["Heading2"]))
    risk_labels = {"Safe": "Aman", "Low": "Rendah", "Medium": "Sedang", "High": "Tinggi"}
    type_labels = {"URL": "URL", "url": "URL", "Email": "Email", "email": "Email", "Message": "Pesan", "message": "Pesan"}
    rows = [["ID", "Jenis", "Risiko", "Skor", "Tanggal"]]
    for item in history_data.get("items", [])[:8]:
        rows.append([
            item.get("id", ""),
            type_labels.get(item.get("type", ""), item.get("type", "")),
            risk_labels.get(item.get("risk_level", ""), item.get("risk_level", "")),
            str(item.get("score", "")),
            item.get("date", ""),
        ])
    hist_table = Table(rows, colWidths=[3.2 * cm, 2.2 * cm, 2.2 * cm, 1.8 * cm, 5.6 * cm])
    hist_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#202020")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#999999")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#EFEFEF")]),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(hist_table)

    doc.build(story)
    return buffer.getvalue()
