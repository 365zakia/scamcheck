import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent


class Config:
    """Base configuration for ScamCheck."""

    SECRET_KEY = os.getenv("SECRET_KEY", "change-me-in-development")
    APP_NAME = os.getenv("APP_NAME", "ScamCheck")
    DEBUG = False
    TESTING = False

    # SQLite database path (local development default).
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{(BASE_DIR / 'instance' / 'scamcheck.db').as_posix()}",
    )


class DevelopmentConfig(Config):
    DEBUG = True


class TestingConfig(Config):
    TESTING = True
    DEBUG = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"


class ProductionConfig(Config):
    DEBUG = False
