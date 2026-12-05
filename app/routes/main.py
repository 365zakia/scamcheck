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

from app.database import get_dashboard_stats, get_scan, list_scans, save_scan
from app.detection import analyze as analyze_content
from app.detection import build_email_content
from app.services.report_service import generate_scan_report_pdf
from app.services.sample_data import get_intelligence_data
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
    data = get_dashboard_stats(days=7, recent_limit=5)
    return render_template("dashboard.html", active_page="dashboard", dashboard=data)


@main_bp.route("/scanner", methods=["GET"])
def scanner():
    # Threat Scanner exposes all three static channels. The active tab can be
    # selected through ``?type=`` so links and tests can target a channel.
    selected_type = request.args.get("type", "url").lower()
    if selected_type not in SCAN_TYPES:
        selected_type = "url"
    return render_template(
        "scanner.html", active_page="scanner", selected_type=selected_type
    )


@main_bp.route("/scan", methods=["POST"])
def scan():
    """Run the rule-based detection engine on submitted scanner content.

    All input is treated as untrusted text. The detector performs static
    analysis only and never visits the submitted URL. Valid, assessed results
    may be saved to scan history after sensitive values are redacted.

    A single analysis object is the source of truth for every channel: the
    object rendered to the user is the same object persisted to scan history
    (when saving is allowed). URL scans are produced once by
    :mod:`app.services.scan_service` (static URL engine) and that exact
    result -- score, risk level, indicators, recommendations -- is stored;
    no second engine is re-run for history. ``email`` and ``message`` use
    the multi-channel engine. Email structured fields are composed by
    :func:`app.detection.build_email_content`. Persistence for
    email/message is opt-in through the ``save_history`` form field.
    """

    scan_type = request.form.get("scan_type", "url").lower()
    if scan_type not in SCAN_TYPES:
        analysis = build_unavailable_analysis(scan_type)
        return render_template(
            "analysis_result.html",
            active_page="scanner",
            analysis=analysis,
            scan_id=None,
        ), 400

    if scan_type == "email":
        content = build_email_content(
            request.form.get("email_sender", ""),
            request.form.get("email_subject", ""),
            request.form.get("email_input", ""),
        )
    else:
        content_map = {
            "url": request.form.get("url_input", ""),
            "message": request.form.get("message_input", ""),
        }
        content = content_map.get(scan_type, "")

    # Persistence is opt-in for email/message content. URL keeps its existing
    # auto-save behaviour when the form field is absent (API/backward compat),
    # while the UI can still opt out through the checkbox (hidden "0" + "1").
    save_values = request.form.getlist("save_history")
    should_save = (
        scan_type == "url" if not save_values else "1" in save_values
    )

    if scan_type == "url":
        # Single canonical result: rendered as-is and persisted as-is.
        analysis = analyze_url_input(content)
        # Keep the exact id returned by save_scan() and pass it to the
        # template as ``scan_id``: the "Download PDF" button is rendered
        # only when a real stored scan exists to link to. The boolean flag
        # is kept for backward compatibility with the result dict shape.
        saved_scan_id = None
        if should_save and analysis.get("analysis_status") == "completed":
            try:
                saved_scan_id = save_scan(analysis)
            except Exception:  # pragma: no cover - defensive logging only
                current_app.logger.exception("Failed to save scan history")
        analysis["saved_to_history"] = saved_scan_id is not None
        return render_template(
            "analysis_result.html",
            active_page="scanner",
            analysis=analysis,
            scan_id=saved_scan_id,
        ), _analysis_status_code(analysis)

    analysis = analyze_content(
        scan_type,
        content,
        sender=request.form.get("message_sender", ""),
        platform=request.form.get("message_platform", ""),
    )

    saved_scan_id = None
    if should_save and analysis.get("valid") and analysis.get("risk_assessed"):
        try:
            saved_scan_id = save_scan(analysis)
        except Exception:  # pragma: no cover - defensive logging only
            current_app.logger.exception("Failed to save scan history")
    analysis["saved_to_history"] = saved_scan_id is not None

    status_code = 200 if analysis.get("valid") and analysis.get("risk_assessed") else 400
    return render_template(
        "analysis_result.html",
        active_page="scanner",
        analysis=analysis,
        scan_id=saved_scan_id,
    ), status_code


@main_bp.route("/api/scan", methods=["POST"])
def api_scan():
    """JSON API for static URL, email, and message analysis.

    The URL response keeps the existing ``scan_service`` contract. Email and
    message responses use the multi-channel result plus an explicit
    ``analysis_status`` (``completed``/``invalid``) and the engine name. API
    scans are never persisted to scan history.
    """

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = request.form

    scan_type = str(data.get("scan_type", "url")).lower()

    if scan_type == "url":
        raw_url = data.get("url_input", data.get("url", ""))
        if not isinstance(raw_url, str):
            raw_url = ""
        analysis = analyze_url_input(raw_url)
        return jsonify(analysis), _analysis_status_code(analysis)

    if scan_type not in {"email", "message"}:
        return jsonify(build_unavailable_analysis(scan_type)), 400

    if scan_type == "email":
        content = build_email_content(
            str(data.get("email_sender", "")),
            str(data.get("email_subject", "")),
            str(data.get("email_input", data.get("content", ""))),
        )
    else:
        content = str(data.get("message_input", data.get("content", "")))

    analysis = analyze_content(
        scan_type,
        content,
        sender=str(data.get("message_sender", "")),
        platform=str(data.get("message_platform", "")),
    )
    completed = bool(analysis.get("valid") and analysis.get("risk_assessed"))
    analysis["analysis_status"] = "completed" if completed else "invalid"
    return jsonify(analysis), 200 if completed else 400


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
    return render_template(
        "analysis_result.html", active_page="scanner", analysis=None, scan_id=None
    )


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
        scan_id=scan_id,
    )


@main_bp.route("/reports")
def reports():
    # Reports summarise the actual stored scans (same SQLite source as the
    # dashboard and history) -- never sample statistics.
    dashboard_data = get_dashboard_stats(days=7, recent_limit=5)
    history_data = list_scans(page=1, per_page=HISTORY_PER_PAGE)
    return render_template(
        "reports.html",
        active_page="reports",
        dashboard=dashboard_data,
        history=history_data,
    )


@main_bp.route("/history/<scan_id>/report.pdf")
def export_scan_report(scan_id: str):
    """Download a PDF generated from one actual stored scan result.

    The PDF is built from the same ``get_scan()`` record rendered by the
    history detail page. ScamCheck is currently a single-user local app
    with no accounts; if it becomes multi-user, an ownership/authorisation
    check must be added here before ``get_scan()`` so one user cannot
    download another user's scan.
    """

    analysis = get_scan(scan_id)
    if analysis is None:
        abort(404)
    pdf_bytes = generate_scan_report_pdf(analysis)
    safe_id = "".join(ch for ch in scan_id if ch.isalnum() or ch in "-_") or "scan"
    return send_file(
        BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"scamcheck-{safe_id}.pdf",
    )


@main_bp.route("/settings")
def settings():
    return render_template("settings.html", active_page="settings")
