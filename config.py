import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent

# Load a local ``.env`` when present (declared in requirements.txt via
# python-dotenv). Environment variables already set in the shell take
# precedence because ``load_dotenv`` does not override them by default.
try:
    from dotenv import load_dotenv

    load_dotenv(BASE_DIR / ".env")
except ImportError:  # pragma: no cover - python-dotenv is a declared dependency
    pass


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


# Development-only fallback. Production (DEBUG/TESTING both off) refuses to
# start without a real SECRET_KEY from the environment; see create_app().
_DEV_ONLY_SECRET_KEY = "development-only-do-not-use-in-production"


class Config:
    """Base configuration for ScamCheck."""

    SECRET_KEY = os.getenv("SECRET_KEY") or None
    APP_NAME = os.getenv("APP_NAME", "ScamCheck")
    DEBUG = False
    TESTING = False

    # CSRF protection (Flask-WTF). Enabled in every configuration, including
    # TestingConfig; tests obtain a real token like a browser does.
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Reject oversized requests before form parsing. The scanner inputs are
    # bounded far below this (URL 2048, message/email 5000 chars).
    MAX_CONTENT_LENGTH = 64 * 1024

    # In-process rate limiting for the scan endpoints (single-process local
    # deployment). See app.security.apply_rate_limit.
    RATE_LIMIT_ENABLED = True
    RATE_LIMIT_MAX_REQUESTS = 30
    RATE_LIMIT_WINDOW_SECONDS = 60

    # SQLite database path (local development default).
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{(BASE_DIR / 'instance' / 'scamcheck.db').as_posix()}",
    )


class DevelopmentConfig(Config):
    """Explicit local development: debug on, dev-only secret fallback."""

    DEBUG = True
    SECRET_KEY = os.getenv("SECRET_KEY") or _DEV_ONLY_SECRET_KEY


class TestingConfig(Config):
    TESTING = True
    DEBUG = False
    SECRET_KEY = os.getenv("SECRET_KEY") or "test-secret"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"


class ProductionConfig(Config):
    """Deployment: debug off; a real SECRET_KEY is required (create_app)."""

    DEBUG = False
    SECRET_KEY = os.getenv("SECRET_KEY") or None
