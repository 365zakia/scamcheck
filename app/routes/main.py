from flask import Blueprint, current_app, render_template, request, send_file
from io import BytesIO

from app.services.report_service import generate_sample_report_pdf
from app.services.sample_data import (
    build_sample_analysis,
    get_dashboard_data,
    get_history_data,
    get_intelligence_data,
)


main_bp = Blueprint("main", __name__)


@main_bp.app_context_processor
def inject_globals():
    return {
        "app_name": current_app.config.get("APP_NAME", "ScamCheck"),
    }


@main_bp.route("/")
def dashboard():
    data = get_dashboard_data()
    return render_template("dashboard.html", active_page="dashboard", dashboard=data)


@main_bp.route("/scanner", methods=["GET"])
def scanner():
    scan_type = request.args.get("type", "url").lower()
    if scan_type not in {"url", "email", "message"}:
        scan_type = "url"
    return render_template("scanner.html", active_page="scanner", selected_type=scan_type)


@main_bp.route("/scan", methods=["POST"])
def scan():
    """Preview-only scan endpoint.

    IMPORTANT: This does not run the real detection engine.
    It returns sample-shaped analysis for UI demonstration.
    """
    scan_type = request.form.get("scan_type", "url").lower()
    if scan_type not in {"url", "email", "message"}:
        scan_type = "url"

    content_map = {
        "url": request.form.get("url_input", ""),
        "email": request.form.get("email_input", ""),
        "message": request.form.get("message_input", ""),
    }
    content = content_map.get(scan_type, "")
    # Basic safety: treat all user content as untrusted text; templates escape by default.
    content = content.strip()[:5000]

    analysis = build_sample_analysis(scan_type, content)
    return render_template("analysis_result.html", active_page="scanner", analysis=analysis)


@main_bp.route("/analysis-result")
def analysis_result():
    # Default preview so the page is reachable and not a dead button.
    analysis = build_sample_analysis("url", "")
    return render_template("analysis_result.html", active_page="scanner", analysis=analysis)


@main_bp.route("/intelligence")
def intelligence():
    data = get_intelligence_data()
    return render_template("intelligence.html", active_page="intelligence", intelligence=data)


@main_bp.route("/history")
def history():
    data = get_history_data()
    q = request.args.get("q", "").strip().lower()
    type_filter = request.args.get("type", "all").lower()
    risk_filter = request.args.get("risk", "all").lower()

    items = data["items"]
    if q:
        items = [
            i for i in items
            if q in i["id"].lower() or q in i["target"].lower() or q in i["type"].lower()
        ]
    if type_filter in {"url", "email", "message"}:
        items = [i for i in items if i["type"].lower() == type_filter]
    if risk_filter in {"safe", "low", "medium", "high"}:
        items = [i for i in items if i["risk_level"].lower() == risk_filter]

    return render_template(
        "history.html",
        active_page="history",
        history={"sample_notice": data["sample_notice"], "items": items},
        filters={"q": request.args.get("q", ""), "type": type_filter, "risk": risk_filter},
    )


@main_bp.route("/reports")
def reports():
    dashboard_data = get_dashboard_data()
    history_data = get_history_data()
    return render_template(
        "reports.html",
        active_page="reports",
        dashboard=dashboard_data,
        history=history_data,
    )


@main_bp.route("/reports/export/sample.pdf")
def export_sample_report():
    dashboard_data = get_dashboard_data()
    history_data = get_history_data()
    pdf_bytes = generate_sample_report_pdf(dashboard_data, history_data)
    return send_file(
        BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name="scamcheck-sample-report-preview.pdf",
    )


@main_bp.route("/settings")
def settings():
    return render_template("settings.html", active_page="settings")
