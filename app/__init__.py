import os

from flask import Flask

_INSECURE_SECRET_KEYS = {
    None,
    "",
    "change-me-in-development",
    "development-only-do-not-use-in-production",
    "replace-with-a-local-secret-key",
}


def _default_config_object() -> str:
    """Pick the config class named by FLASK_ENV (default: development)."""

    env = os.getenv("FLASK_ENV", "development").strip().lower()
    if env == "production":
        return "config.ProductionConfig"
    return "config.DevelopmentConfig"


def create_app(config_object: str | object | None = None) -> Flask:
    """Application factory for ScamCheck.

    ``config_object`` may be a dotted path (``"config.TestingConfig"``), a
    config class, or ``None`` to select from ``FLASK_ENV``
    (``production`` -> ProductionConfig, otherwise DevelopmentConfig).
    """

    if config_object is None:
        config_object = _default_config_object()

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_object)

    # Fail closed outside development/testing: never run a deployment with
    # a missing/placeholder secret key (sessions back the CSRF tokens).
    if not app.config.get("TESTING") and not app.config.get("DEBUG"):
        if app.config.get("SECRET_KEY") in _INSECURE_SECRET_KEYS:
            raise RuntimeError(
                "SECRET_KEY wajib diisi dari environment variable untuk "
                "mode production. Salin .env.example menjadi .env dan isi "
                "SECRET_KEY dengan nilai acak yang kuat."
            )

    # CSRF protection for form POSTs. The JSON API is exempted in routes
    # registration below: it is stateless, sets no auth cookie, and clients
    # authenticate with no session, so a cross-site form cannot ride it.
    from flask_wtf.csrf import CSRFProtect

    csrf = CSRFProtect(app)
    app.extensions["scamcheck_csrf"] = csrf

    from app.security import (
        apply_rate_limit,
        apply_request_too_large_handler,
        apply_security_headers,
    )

    apply_security_headers(app)
    apply_rate_limit(app)
    apply_request_too_large_handler(app)

    # Persisted scan history (HEAD).
    from app.database import init_db

    init_db(app)

    # Register application routes/blueprints.
    from app.routes import register_routes

    register_routes(app, csrf=csrf)

    return app
