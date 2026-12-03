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
    story.append(Paragraph("ScamCheck - Sample Scan Report (Preview)", styles["SCHeading"]))
    story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles["SCBody"]))
    story.append(Paragraph(
        "<b>IMPORTANT:</b> This report contains SAMPLE/PREVIEW data only. "
        "The ScamCheck detection engine is not implemented yet. Do not use this report as a real threat assessment.",
        styles["SCNotice"],
    ))

    stats = dashboard_data.get("stats", {})
    stat_table = Table([
        ["Metric", "Value (Sample)"],
        ["Total scans", str(stats.get("total_scans", "-"))],
        ["Threats detected", str(stats.get("threats_detected", "-"))],
        ["Safe scans", str(stats.get("safe_scans", "-"))],
        ["Active channels", str(stats.get("active_channels", "-"))],
    ], colWidths=[8 * cm, 7 * cm])
    stat_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#202020")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F5F5F5")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#999999")),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(Paragraph("Summary Statistics", styles["Heading2"]))
    story.append(stat_table)
    story.append(Spacer(1, 0.5 * cm))

    story.append(Paragraph("Recent Scan History (Sample)", styles["Heading2"]))
    rows = [["ID", "Type", "Risk", "Score", "Date"]]
    for item in history_data.get("items", [])[:8]:
        rows.append([item.get("id", ""), item.get("type", ""), item.get("risk_level", ""), str(item.get("score", "")), item.get("date", "")])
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
