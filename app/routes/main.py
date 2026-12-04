from io import BytesIO

from flask import (
    Blueprint,
    abort,
    current_app,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from app.database import get_scan, list_scans, save_scan
from app.detection import analyze as analyze_content
from app.services.report_service import generate_sample_report_pdf
from app.services.sample_data import (
    get_dashboard_data,
    get_intelligence_data,
)


main_bp = Blueprint("main", __name__)

HISTORY_PER_PAGE = 10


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
    """Run the rule-based detection engine on submitted scanner content.

    All input is treated as untrusted text. The detector performs static
    analysis only and never visits the submitted URL. Valid, assessed results
    are saved to scan history after sensitive values are redacted.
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

    analysis = analyze_content(scan_type, content)

    if analysis.get("valid") and analysis.get("risk_assessed"):
        try:
            save_scan(analysis)
        except Exception:  # pragma: no cover - defensive logging only
            current_app.logger.exception("Failed to save scan history")

    return render_template("analysis_result.html", active_page="scanner", analysis=analysis)


@main_bp.route("/analysis-result")
def analysis_result():
    # There is no scan to display on a direct GET. Send users back to the form
    # instead of rendering fabricated preview data.
    return redirect(url_for("main.scanner"))


@main_bp.route("/intelligence")
def intelligence():
    data = get_intelligence_data()
    return render_template("intelligence.html", active_page="intelligence", intelligence=data)


@main_bp.route("/history")
def history():
    q = request.args.get("q", "").strip()
    type_filter = request.args.get("type", "all").lower()
    risk_filter = request.args.get("risk", "all").lower()
    page = request.args.get("page", 1, type=int)

    if type_filter not in {"url", "email", "message"}:
        type_filter = "all"
    if risk_filter not in {"low", "medium", "high"}:
        risk_filter = "all"

    data = list_scans(
        q=q or None,
        scan_type=None if type_filter == "all" else type_filter,
        risk_level=None if risk_filter == "all" else risk_filter,
        page=page or 1,
        per_page=HISTORY_PER_PAGE,
    )

    return render_template(
        "history.html",
        active_page="history",
        history=data,
        filters={"q": q, "type": type_filter, "risk": risk_filter},
    )


@main_bp.route("/history/<scan_id>")
def history_detail(scan_id: str):
    analysis = get_scan(scan_id)
    if analysis is None:
        abort(404)
    return render_template(
        "analysis_result.html",
        active_page="history",
        analysis=analysis,
    )


@main_bp.route("/reports")
def reports():
    dashboard_data = get_dashboard_data()
    history_data = list_scans(page=1, per_page=HISTORY_PER_PAGE)
    return render_template(
        "reports.html",
        active_page="reports",
        dashboard=dashboard_data,
        history=history_data,
    )


@main_bp.route("/reports/export/sample.pdf")
def export_sample_report():
    dashboard_data = get_dashboard_data()
    history_data = list_scans(page=1, per_page=HISTORY_PER_PAGE)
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
