from io import BytesIO

from flask import (
    Blueprint,
    abort,
    current_app,
    jsonify,
    render_template,
    request,
    send_file,
)

from app.database import get_scan, list_scans, save_scan
from app.detection import analyze as analyze_content
from app.services.report_service import generate_sample_report_pdf
from app.services.sample_data import (
    get_dashboard_data,
    get_intelligence_data,
)
from app.services.scan_service import analyze_url_input, build_unavailable_analysis


main_bp = Blueprint("main", __name__)

HISTORY_PER_PAGE = 10

SCAN_TYPES = {"url", "email", "message"}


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
    # Threat Scanner currently exposes the real URL analyzer only. Email and
    # message channels remain visible in the UI but are marked unavailable.
    return render_template("scanner.html", active_page="scanner", selected_type="url")


@main_bp.route("/scan", methods=["POST"])
def scan():
    """Run the rule-based detection engine on submitted scanner content.

    All input is treated as untrusted text. The detector performs static
    analysis only and never visits the submitted URL. Valid, assessed results
    are saved to scan history after sensitive values are redacted.

    Merge note: this preserves the HEAD multi-channel engine
    (``app.detection.analyze``) and scan-history persistence. The incoming
    static URL flow remains available via :func:`app.detection.analyze_url`,
    :mod:`app.services.scan_service`, and the ``/api/scan`` endpoint added in
    the incoming change. (The incoming ``scan_type != "url" -> 400``
    restriction on ``/scan`` conflicts with HEAD's multi-channel behavior and
    with ``tests/test_history.py``; it is intentionally not applied here.)
    """

    scan_type = request.form.get("scan_type", "url").lower()
    if scan_type not in SCAN_TYPES:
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


@main_bp.route("/api/scan", methods=["POST"])
def api_scan():
    """JSON API for the static URL analysis flow (incoming change)."""

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = request.form

    scan_type = str(data.get("scan_type", "url")).lower()
    if scan_type != "url":
        return jsonify(build_unavailable_analysis(scan_type)), 400

    raw_url = data.get("url_input", data.get("url", ""))
    if not isinstance(raw_url, str):
        raw_url = ""

    analysis = analyze_url_input(raw_url)
    return jsonify(analysis), _analysis_status_code(analysis)


def _analysis_status_code(analysis: dict) -> int:
    status = analysis.get("analysis_status")
    if status == "completed":
        return 200
    if status == "invalid":
        return 400
    if status == "unavailable":
        return 400
    return 500


@main_bp.route("/analysis-result")
def analysis_result():
    # Without a scan there is no result; show an empty state instead of dummy
    # data. (Incoming renders an empty state; HEAD redirects to the scanner.
    # No fabricated preview is rendered either way.)
    return render_template("analysis_result.html", active_page="scanner", analysis=None)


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
