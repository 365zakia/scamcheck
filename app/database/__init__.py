"""Database package for persisted scan history."""

from .repository import (
    get_dashboard_stats,
    get_db,
    get_scan,
    init_db,
    list_scans,
    save_scan,
)
from .sanitizer import redact_sensitive

__all__ = [
    "get_dashboard_stats",
    "get_db",
    "get_scan",
    "init_db",
    "list_scans",
    "redact_sensitive",
    "save_scan",
]
