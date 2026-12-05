from flask import Flask


def register_routes(app: Flask, csrf=None) -> None:
    """Register application routes/blueprints.

    The JSON API endpoint (``POST /api/scan``) is exempt from CSRF token
    checks: it is stateless, uses no cookies/authentication, and only
    accepts ``application/json`` (or form data sent directly by a client,
    never by a cross-site browser form riding a session). The HTML scanner
    form (``POST /scan``) is fully protected.
    """

    from app.routes.main import main_bp

    app.register_blueprint(main_bp)

    if csrf is not None:
        # Flask-WTF matches exemptions against ``module.function``.
        csrf.exempt("app.routes.main.api_scan")
