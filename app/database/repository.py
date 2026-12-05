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


def _is_completed_url_result(result: dict) -> bool:
    """True for the canonical URL result from ``scan_service``.

    URL scans produce a single result object (``analysis_status`` /
    ``is_valid`` / ``indicators``) that is rendered to the user *and* stored;
    they never re-run a second engine for history. Email/message results use
    the legacy ``valid`` / ``risk_assessed`` / ``findings`` shape.
    """

    return (
        result.get("analysis_status") == "completed"
        and bool(result.get("is_valid"))
        and result.get("risk_score") is not None
    )


def _result_findings(result: dict) -> list[dict]:
    """Normalise either result shape to repository finding rows."""

    raw = result.get("findings")
    if raw:
        return [item for item in raw if isinstance(item, dict)]
    normalized = []
    for item in result.get("indicators") or []:
        if not isinstance(item, dict):
            continue
        normalized.append(
            {
                "code": item.get("key") or item.get("code", ""),
                "indicator": item.get("name") or item.get("indicator", ""),
                "explanation": item.get("explanation", ""),
                "category": item.get("group") or item.get("category", ""),
                "weight": item.get("contribution", item.get("weight", 0)),
                "severity": str(item.get("severity", "low")).lower(),
                "module": item.get("module") or "ScamCheck Static URL Engine",
                "evidence": item.get("evidence", ""),
            }
        )
    return normalized


def _result_category_scores(result: dict) -> list:
    """Return category scores, deriving them from URL group breakdown."""

    if result.get("category_scores"):
        return result["category_scores"]
    scores = []
    for item in result.get("score_breakdown") or []:
        if not isinstance(item, dict):
            continue
        score = int(item.get("score") or 0)
        scores.append(
            {
                "category": item.get("group", ""),
                "label": item.get("label", item.get("group", "")),
                "score": score,
                "cap": item.get("cap"),
                "severity": (
                    "high" if score >= 18 else "medium" if score >= 10 else "low"
                ),
            }
        )
    return scores


def _result_module_summary(result: dict, findings: list[dict]) -> list:
    if result.get("module_summary"):
        return result["module_summary"]
    counts: dict[str, int] = {}
    for finding in findings:
        module = str(finding.get("module") or "Detection Engine")
        counts[module] = counts.get(module, 0) + 1
    if result.get("checks"):
        return [
            {"module": check.get("name", ""), "count": int(check.get("count") or 0)}
            for check in result["checks"]
            if isinstance(check, dict) and int(check.get("count") or 0) > 0
        ]
    return [{"module": name, "count": count} for name, count in counts.items()]


def save_scan(result: dict) -> str | None:
    """Persist a scored scan and return its id.

    Returns ``None`` when the result is not a valid, assessed scan. Invalid or
    unassessable input is deliberately not stored as a Low Risk entry.
    """

    if not isinstance(result, dict):
        return None
    completed_url = _is_completed_url_result(result)
    if not completed_url and (
        not result.get("valid") or not result.get("risk_assessed")
    ):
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
    for item in _result_findings(result):
        try:
            weight = int(item.get("weight") or 0)
        except (TypeError, ValueError):
            weight = 0
        findings.append(
            {
                "code": redact_sensitive(item.get("code") or item.get("key", "")),
                "indicator": redact_sensitive(
                    item.get("indicator") or item.get("name", "")
                ),
                "explanation": redact_sensitive(item.get("explanation", "")),
                "category": redact_sensitive(
                    item.get("category") or item.get("group", "")
                ),
                "weight": weight,
                "severity": redact_sensitive(
                    str(item.get("severity", "low")).lower()
                ),
                "module": redact_sensitive(item.get("module", "")),
                "evidence": redact_sensitive(item.get("evidence", "")),
            }
        )

    # Keep the exact timestamp of the single result object when available so
    # the rendered result, history, dashboard and PDF all agree.
    generated_at = str(result.get("generated_at") or "").strip()
    created_at = (
        generated_at
        if len(generated_at) == 19 and generated_at[4] == "-" and generated_at[13] == ":"
        else datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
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
                    _json_dump(_result_category_scores(result)),
                    _json_dump(_result_module_summary(result, findings)),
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
    category_scores = _json_load(row["category_scores"], [])
    stored_findings = [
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
    ]
    return {
        "is_sample": False,
        "from_history": True,
        # Compatibility aliases for consumers of the URL result shape: the
        # same stored findings, score and level -- never re-analysed.
        # (No ``analysis_status`` key: the history detail template renders
        # stored scans through the findings branch.)
        "is_valid": True,
        "indicators": [
            {
                "key": finding["code"],
                "name": finding["indicator"],
                "group": finding["category"],
                "explanation": finding["explanation"],
                "evidence": finding["evidence"],
                "severity": finding["severity"],
                "module": finding["module"],
                "weight": finding["weight"],
                "contribution": finding["weight"],
                "status": "detected",
            }
            for finding in stored_findings
        ],
        "indicator_count": row["finding_count"],
        "engine": row["engine"],
        "engine_version": row["engine_version"],
        "scan_type": row["scan_type"],
        "type_label": TYPE_LABELS.get(
            row["scan_type"], row["scan_type"].upper()
        ),
        "content": row["content"],
        "valid": True,
        "input_validation": {"valid": True, "errors": [], "warnings": []},
        "findings": stored_findings,
        "finding_count": row["finding_count"],
        "module_summary": _json_load(row["module_summary"], []),
        "risk_assessed": True,
        "risk_score": row["risk_score"],
        "risk_level": risk_level,
        "risk_label": LEVEL_LABELS.get(risk_level, risk_level),
        "risk_class": risk_level.lower(),
        "category_scores": category_scores,
        "score_breakdown": [
            {
                "group": item.get("category", ""),
                "label": item.get("label", item.get("category", "")),
                "score": item.get("score", 0),
                "cap": item.get("cap"),
            }
            for item in category_scores
            if isinstance(item, dict) and item.get("cap") is not None
        ],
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


def _normalize_scan_row(row) -> dict:
    """Normalize a scans row for dashboard/history display."""
    raw_level = str(row["risk_level"] or "").strip()
    normalized = _normalize_level(raw_level)
    # Keep unknown levels visible/safe instead of crashing or misclassifying.
    if normalized is None:
        risk_class = "unknown"
        risk_label = raw_level if raw_level else "Tidak diketahui"
        risk_level = raw_level or "Unknown"
    else:
        risk_class = normalized.lower()
        risk_label = LEVEL_LABELS.get(normalized, normalized)
        risk_level = normalized

    scan_type = str(row["scan_type"] or "").strip().lower()
    return {
        "id": row["id"],
        "scan_type": scan_type,
        "type": TYPE_LABELS.get(scan_type, scan_type.upper() or "-"),
        "target": _preview(row["content"]),
        "risk_level": risk_level,
        "risk_class": risk_class,
        "risk_label": risk_label,
        "score": row["risk_score"],
        "finding_count": row["finding_count"],
        "date": _format_date(row["created_at"]),
    }


def get_dashboard_stats(days: int = 7, recent_limit: int = 5) -> dict:
    """Return dashboard statistics derived from stored scans.

    Uses SQL aggregation (no full-table loading) and returns safe defaults when
    there is no data. Unknown risk levels are counted separately and not merged
    into Low/Medium/High buckets.
    """
    days = max(1, min(30, int(days or 7)))
    recent_limit = max(1, min(10, int(recent_limit or 5)))

    database = get_db()
    with database.connection() as connection:
        totals = connection.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END) AS high_risk,
                SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) AS medium_risk,
                SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END) AS low_risk,
                SUM(CASE WHEN risk_level IN ('High', 'Medium') THEN 1 ELSE 0 END) AS threats_detected,
                SUM(CASE WHEN risk_level NOT IN ('High', 'Medium', 'Low') THEN 1 ELSE 0 END) AS unknown_risk
            FROM scans
            """
        ).fetchone()

        type_rows = connection.execute(
            """
            SELECT scan_type, COUNT(*) AS total
            FROM scans
            GROUP BY scan_type
            """
        ).fetchall()

        activity_rows = connection.execute(
            """
            WITH RECURSIVE days(day) AS (
                SELECT date('now', 'localtime', ?)
                UNION ALL
                SELECT date(day, '+1 day')
                FROM days
                WHERE day < date('now', 'localtime')
            )
            SELECT
                days.day AS day,
                COALESCE(COUNT(scans.id), 0) AS total
            FROM days
            LEFT JOIN scans
                ON date(scans.created_at) = days.day
            GROUP BY days.day
            ORDER BY days.day ASC
            """,
            (f"-{days - 1} day",),
        ).fetchall()

        recent_rows = connection.execute(
            """
            SELECT id, scan_type, content, risk_score, risk_level,
                   finding_count, created_at
            FROM scans
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            (recent_limit,),
        ).fetchall()

    total_scans = int(totals["total_scans"] or 0)
    high_risk = int(totals["high_risk"] or 0)
    medium_risk = int(totals["medium_risk"] or 0)
    low_risk = int(totals["low_risk"] or 0)
    threats_detected = int(totals["threats_detected"] or 0)
    unknown_risk = int(totals["unknown_risk"] or 0)

    type_counts = {key: 0 for key in ALLOWED_TYPES}
    for row in type_rows:
        scan_type = _normalize_type(row["scan_type"])
        if scan_type:
            type_counts[scan_type] = int(row["total"] or 0)

    def _pct(count: int) -> float:
        if total_scans <= 0:
            return 0.0
        return round((count / total_scans) * 100, 1)

    risk_distribution = [
        {"key": "low", "label": "Low Risk", "label_id": "Risiko Rendah", "count": low_risk, "percent": _pct(low_risk), "class": "low"},
        {"key": "medium", "label": "Medium Risk", "label_id": "Risiko Sedang", "count": medium_risk, "percent": _pct(medium_risk), "class": "medium"},
        {"key": "high", "label": "High Risk", "label_id": "Risiko Tinggi", "count": high_risk, "percent": _pct(high_risk), "class": "high"},
    ]

    activity = [
        {
            "date": row["day"],
            "label": row["day"][5:],
            "count": int(row["total"] or 0),
        }
        for row in activity_rows
    ]
    max_activity = max((item["count"] for item in activity), default=0)

    recent_scans = [_normalize_scan_row(row) for row in recent_rows]

    return {
        "total_scans": total_scans,
        "threats_detected": threats_detected,
        "high_risk": high_risk,
        "medium_risk": medium_risk,
        "low_risk": low_risk,
        "unknown_risk": unknown_risk,
        "safe_rate": _pct(low_risk),
        "threat_rate": _pct(threats_detected),
        "risk_distribution": risk_distribution,
        "type_stats": [
            {"key": "url", "label": "URL", "count": type_counts["url"]},
            {"key": "email", "label": "Email", "count": type_counts["email"]},
            {"key": "message", "label": "Pesan", "count": type_counts["message"]},
        ],
        "activity": activity,
        "activity_max": max_activity,
        "recent_scans": recent_scans,
        "has_data": total_scans > 0,
        "days": days,
    }
