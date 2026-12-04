"""SQLite persistence for scan results.

Only scans that were validated and scored are written. All text is redacted by
:mod:`app.database.sanitizer` before it reaches the database, so passwords,
OTP/PIN values, tokens, and account numbers are never stored in clear text.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from flask import current_app

from .sanitizer import redact_sensitive


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    scan_type TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    engine TEXT NOT NULL DEFAULT '',
    engine_version TEXT NOT NULL DEFAULT '',
    explanation TEXT NOT NULL DEFAULT '',
    recommendations TEXT NOT NULL DEFAULT '[]',
    category_scores TEXT NOT NULL DEFAULT '[]',
    module_summary TEXT NOT NULL DEFAULT '[]',
    finding_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_created_at
    ON scans (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_scan_type
    ON scans (scan_type);
CREATE INDEX IF NOT EXISTS idx_scans_risk_level
    ON scans (risk_level);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    position INTEGER NOT NULL DEFAULT 0,
    code TEXT NOT NULL,
    indicator TEXT NOT NULL,
    explanation TEXT NOT NULL,
    category TEXT NOT NULL,
    weight INTEGER NOT NULL DEFAULT 0,
    severity TEXT NOT NULL DEFAULT 'low',
    module TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id
    ON findings (scan_id, position);
"""

TYPE_LABELS = {"url": "URL", "email": "Email", "message": "Pesan"}
LEVEL_LABELS = {"Low": "Rendah", "Medium": "Sedang", "High": "Tinggi"}
ALLOWED_TYPES = ("url", "email", "message")
ALLOWED_LEVELS = ("Low", "Medium", "High")


def _parse_sqlite_path(uri: str) -> str:
    if not uri or not uri.startswith("sqlite:"):
        raise ValueError("Only sqlite:// database URIs are supported.")
    path = uri[len("sqlite:") :]
    if path.startswith("///"):
        path = path[3:]
    elif path.startswith("//"):
        path = path[2:]
    return path


class SQLiteDatabase:
    """Small connection wrapper that also supports in-memory test databases."""

    def __init__(self, uri: str):
        self.uri = uri
        self.path = _parse_sqlite_path(uri)
        self.is_memory = self.path in {"", ":memory:"}
        self._shared: sqlite3.Connection | None = None

    def _new_connection(self, target: str) -> sqlite3.Connection:
        connection = sqlite3.connect(target, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def connect(self) -> sqlite3.Connection:
        if self.is_memory:
            if self._shared is None:
                self._shared = self._new_connection(":memory:")
            return self._shared
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        return self._new_connection(self.path)

    @contextmanager
    def connection(self):
        connection = self.connect()
        try:
            yield connection
            connection.commit()
        finally:
            if not self.is_memory:
                connection.close()

    def init_schema(self) -> None:
        with self.connection() as connection:
            connection.executescript(SCHEMA)


def init_db(app) -> SQLiteDatabase:
    """Create the database wrapper and ensure the schema exists."""

    database = SQLiteDatabase(app.config["SQLALCHEMY_DATABASE_URI"])
    database.init_schema()
    app.extensions["scamcheck_db"] = database
    return database


def get_db() -> SQLiteDatabase:
    database = current_app.extensions.get("scamcheck_db")
    if database is None:
        raise RuntimeError("Scan history database has not been initialized.")
    return database


def _json_dump(value: object) -> str:
    return json.dumps(value, ensure_ascii=False)


def _json_load(value: str, fallback):
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return fallback


def _format_date(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    return text.replace("T", " ")[:16]


def _preview(content: str, limit: int = 120) -> str:
    line = " ".join((content or "").split())
    if not line:
        return "(tanpa teks)"
    return line if len(line) <= limit else line[:limit].rstrip() + "…"


def _normalize_level(value: object) -> str | None:
    text = str(value or "").strip().lower()
    for level in ALLOWED_LEVELS:
        if level.lower() == text:
            return level
    return None


def _normalize_type(value: object) -> str | None:
    text = str(value or "").strip().lower()
    return text if text in ALLOWED_TYPES else None


def save_scan(result: dict) -> str | None:
    """Persist a scored scan and return its id.

    Returns ``None`` when the result is not a valid, assessed scan. Invalid or
    unassessable input is deliberately not stored as a Low Risk entry.
    """

    if not isinstance(result, dict):
        return None
    if not result.get("valid") or not result.get("risk_assessed"):
        return None

    scan_type = _normalize_type(result.get("scan_type"))
    risk_level = _normalize_level(result.get("risk_level"))
    scan_id = str(result.get("id") or "").strip()
    if not scan_type or not risk_level or not scan_id:
        return None

    try:
        risk_score = int(result.get("risk_score") or 0)
    except (TypeError, ValueError):
        return None
    risk_score = max(0, min(100, risk_score))

    findings = []
    for item in result.get("findings") or []:
        if not isinstance(item, dict):
            continue
        findings.append(
            {
                "code": redact_sensitive(item.get("code", "")),
                "indicator": redact_sensitive(item.get("indicator", "")),
                "explanation": redact_sensitive(item.get("explanation", "")),
                "category": redact_sensitive(item.get("category", "")),
                "weight": int(item.get("weight") or 0),
                "severity": redact_sensitive(item.get("severity", "low")),
                "module": redact_sensitive(item.get("module", "")),
                "evidence": redact_sensitive(item.get("evidence", "")),
            }
        )

    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    database = get_db()
    with database.connection() as connection:
        try:
            connection.execute(
                """
                INSERT INTO scans (
                    id, scan_type, content, risk_score, risk_level, engine,
                    engine_version, explanation, recommendations,
                    category_scores, module_summary, finding_count, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    scan_type,
                    redact_sensitive(result.get("content", "")),
                    risk_score,
                    risk_level,
                    redact_sensitive(result.get("engine", "")),
                    redact_sensitive(result.get("engine_version", "")),
                    redact_sensitive(result.get("explanation", "")),
                    _json_dump(
                        [
                            redact_sensitive(item)
                            for item in result.get("recommendations") or []
                        ]
                    ),
                    _json_dump(result.get("category_scores") or []),
                    _json_dump(result.get("module_summary") or []),
                    len(findings),
                    created_at,
                ),
            )
        except sqlite3.IntegrityError:
            return None

        connection.executemany(
            """
            INSERT INTO findings (
                scan_id, position, code, indicator, explanation, category,
                weight, severity, module, evidence
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    scan_id,
                    position,
                    finding["code"],
                    finding["indicator"],
                    finding["explanation"],
                    finding["category"],
                    finding["weight"],
                    finding["severity"],
                    finding["module"],
                    finding["evidence"],
                )
                for position, finding in enumerate(findings)
            ],
        )

    return scan_id


def get_scan(scan_id: str) -> dict | None:
    """Return a stored scan with its findings, or ``None``."""

    if not scan_id:
        return None
    database = get_db()
    with database.connection() as connection:
        row = connection.execute(
            "SELECT * FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        if row is None:
            return None
        findings = connection.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY position",
            (scan_id,),
        ).fetchall()

    risk_level = row["risk_level"]
    return {
        "is_sample": False,
        "from_history": True,
        "engine": row["engine"],
        "engine_version": row["engine_version"],
        "scan_type": row["scan_type"],
        "type_label": TYPE_LABELS.get(
            row["scan_type"], row["scan_type"].upper()
        ),
        "content": row["content"],
        "valid": True,
        "input_validation": {"valid": True, "errors": [], "warnings": []},
        "findings": [
            {
                "code": finding["code"],
                "indicator": finding["indicator"],
                "explanation": finding["explanation"],
                "category": finding["category"],
                "weight": finding["weight"],
                "severity": finding["severity"],
                "module": finding["module"],
                "evidence": finding["evidence"],
            }
            for finding in findings
        ],
        "finding_count": row["finding_count"],
        "module_summary": _json_load(row["module_summary"], []),
        "risk_assessed": True,
        "risk_score": row["risk_score"],
        "risk_level": risk_level,
        "risk_label": LEVEL_LABELS.get(risk_level, risk_level),
        "risk_class": risk_level.lower(),
        "category_scores": _json_load(row["category_scores"], []),
        "explanation": row["explanation"],
        "recommendations": _json_load(row["recommendations"], []),
        "disclaimer": (
            "Hasil ini berasal dari riwayat pemindaian yang tersimpan. "
            "Bersifat indikatif, bukan kepastian bahwa konten adalah penipuan "
            "atau aman. Beberapa data sensitif telah disamarkan."
        ),
        "generated_at": row["created_at"],
        "id": row["id"],
    }


def list_scans(
    q: str | None = None,
    scan_type: str | None = None,
    risk_level: str | None = None,
    page: int = 1,
    per_page: int = 10,
) -> dict:
    """Return filtered, paginated scan history."""

    page = max(1, int(page or 1))
    per_page = max(1, min(50, int(per_page or 10)))

    clauses: list[str] = []
    params: list[object] = []

    normalized_type = _normalize_type(scan_type)
    if normalized_type:
        clauses.append("scan_type = ?")
        params.append(normalized_type)

    normalized_level = _normalize_level(risk_level)
    if normalized_level:
        clauses.append("risk_level = ?")
        params.append(normalized_level)

    search = (q or "").strip()
    if search:
        pattern = f"%{search.lower()}%"
        clauses.append(
            "(LOWER(id) LIKE ? OR LOWER(content) LIKE ? OR LOWER(scan_type) LIKE ?)"
        )
        params.extend([pattern, pattern, pattern])

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    database = get_db()
    with database.connection() as connection:
        total = connection.execute(
            f"SELECT COUNT(*) AS total FROM scans {where}", params
        ).fetchone()["total"]
        offset = (page - 1) * per_page
        rows = connection.execute(
            f"""
            SELECT id, scan_type, content, risk_score, risk_level,
                   finding_count, created_at
            FROM scans {where}
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, per_page, offset],
        ).fetchall()

    pages = max(1, (total + per_page - 1) // per_page) if total else 1
    items = [
        {
            "id": row["id"],
            "scan_type": row["scan_type"],
            "type": TYPE_LABELS.get(row["scan_type"], row["scan_type"]),
            "target": _preview(row["content"]),
            "risk_level": row["risk_level"],
            "risk_class": row["risk_level"].lower(),
            "risk_label": LEVEL_LABELS.get(
                row["risk_level"], row["risk_level"]
            ),
            "score": row["risk_score"],
            "finding_count": row["finding_count"],
            "date": _format_date(row["created_at"]),
        }
        for row in rows
    ]

    return {
        "items": items,
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages,
        "has_prev": page > 1,
        "has_next": page < pages,
        "prev_page": page - 1,
        "next_page": page + 1,
    }
