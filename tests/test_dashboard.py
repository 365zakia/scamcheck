"""Tests for dashboard intelligence statistics and rendering."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta

import config
from app import create_app
from app.database import get_db, get_dashboard_stats, save_scan
from app.detection import analyze


class _FileConfig(config.TestingConfig):
    SQLALCHEMY_DATABASE_URI = ""


def _make_scan(
    scan_id: str,
    scan_type: str,
    content: str,
    risk_level: str,
    risk_score: int,
    created_at: str,
    findings: list[dict] | None = None,
):
    return {
        "id": scan_id,
        "scan_type": scan_type,
        "content": content,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "engine": "test-engine",
        "engine_version": "1.0.0",
        "valid": True,
        "risk_assessed": True,
        "explanation": "Test explanation.",
        "recommendations": ["Verify through official channels."],
        "category_scores": [],
        "module_summary": [],
        "findings": findings or [],
    }


def _insert_scan(app, scan: dict, created_at: str | None = None) -> str:
    with app.app_context():
        scan_id = save_scan(scan)
        assert scan_id is not None
        if created_at is not None:
            with get_db().connection() as connection:
                connection.execute(
                    "UPDATE scans SET created_at = ? WHERE id = ?",
                    (created_at, scan_id),
                )
        return scan_id


class DashboardStatsTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("config.TestingConfig")
        self.client = self.app.test_client()

    def test_empty_database_returns_zero_stats(self):
        response = self.client.get("/")
        body = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn("Dashboard Intelligence", body)
        self.assertIn("Belum ada riwayat pemindaian", body)
        self.assertIn("Belum ada data risiko", body)

        with self.app.app_context():
            stats = get_dashboard_stats(days=7, recent_limit=5)
        self.assertEqual(stats["total_scans"], 0)
        self.assertEqual(stats["threats_detected"], 0)
        self.assertEqual(stats["high_risk"], 0)
        self.assertEqual(stats["medium_risk"], 0)
        self.assertEqual(stats["low_risk"], 0)
        self.assertEqual(stats["unknown_risk"], 0)
        self.assertFalse(stats["has_data"])
        self.assertEqual(len(stats["activity"]), 7)
        self.assertTrue(all(point["count"] == 0 for point in stats["activity"]))
        self.assertEqual([t["count"] for t in stats["type_stats"]], [0, 0, 0])

    def test_only_low_risk(self):
        _insert_scan(self.app, _make_scan("SC-LOW-1", "url", "https://example.com", "Low", 10, "2026-12-05 10:00:00"))
        _insert_scan(self.app, _make_scan("SC-LOW-2", "message", "Halo aman", "Low", 5, "2026-12-05 11:00:00"))
        with self.app.app_context():
            stats = get_dashboard_stats()
        self.assertEqual((stats["total_scans"], stats["threats_detected"], stats["high_risk"], stats["medium_risk"], stats["low_risk"]), (2, 0, 0, 0, 2))

    def test_only_medium_risk(self):
        _insert_scan(self.app, _make_scan("SC-MED-1", "email", "promo@example.com", "Medium", 45, "2026-12-05 10:00:00"))
        with self.app.app_context():
            stats = get_dashboard_stats()
        self.assertEqual((stats["total_scans"], stats["threats_detected"], stats["high_risk"], stats["medium_risk"], stats["low_risk"]), (1, 1, 0, 1, 0))

    def test_only_high_risk(self):
        _insert_scan(self.app, _make_scan("SC-HIGH-1", "url", "http://evil.test", "High", 90, "2026-12-05 10:00:00"))
        with self.app.app_context():
            stats = get_dashboard_stats()
        self.assertEqual((stats["total_scans"], stats["threats_detected"], stats["high_risk"], stats["medium_risk"], stats["low_risk"]), (1, 1, 1, 0, 0))

    def test_mixed_levels_type_stats_and_percentages(self):
        now = datetime.now()
        _insert_scan(self.app, _make_scan("SC-MIX-1", "url", "https://a.test", "Low", 10, now.strftime("%Y-%m-%d 09:00:00")), now.strftime("%Y-%m-%d 09:00:00"))
        _insert_scan(self.app, _make_scan("SC-MIX-2", "url", "https://b.test", "Medium", 45, now.strftime("%Y-%m-%d 10:00:00")), now.strftime("%Y-%m-%d 10:00:00"))
        _insert_scan(self.app, _make_scan("SC-MIX-3", "email", "email@test", "High", 88, now.strftime("%Y-%m-%d 11:00:00")), now.strftime("%Y-%m-%d 11:00:00"))
        _insert_scan(self.app, _make_scan("SC-MIX-4", "message", "pesan", "Low", 2, now.strftime("%Y-%m-%d 12:00:00")), now.strftime("%Y-%m-%d 12:00:00"))

        with self.app.app_context():
            stats = get_dashboard_stats(days=7, recent_limit=5)

        self.assertEqual(stats["total_scans"], 4)
        self.assertEqual(stats["threats_detected"], 2)
        self.assertEqual(stats["high_risk"], 1)
        self.assertEqual(stats["medium_risk"], 1)
        self.assertEqual(stats["low_risk"], 2)
        self.assertEqual(stats["threat_rate"], 50.0)
        self.assertEqual(stats["safe_rate"], 50.0)
        type_counts = {item["key"]: item["count"] for item in stats["type_stats"]}
        self.assertEqual(type_counts, {"url": 2, "email": 1, "message": 1})
        dist = {item["key"]: item for item in stats["risk_distribution"]}
        self.assertEqual(dist["low"]["percent"], 50.0)
        self.assertEqual(dist["medium"]["percent"], 25.0)
        self.assertEqual(dist["high"]["percent"], 25.0)

    def test_scan_activity_by_date_includes_days_without_scans(self):
        now = datetime.now()
        day0 = now.strftime("%Y-%m-%d 08:00:00")
        day2 = (now - timedelta(days=2)).strftime("%Y-%m-%d 09:00:00")
        day6 = (now - timedelta(days=6)).strftime("%Y-%m-%d 10:00:00")
        _insert_scan(self.app, _make_scan("SC-ACT-1", "url", "https://a.test", "Low", 1, day0), day0)
        _insert_scan(self.app, _make_scan("SC-ACT-2", "url", "https://b.test", "High", 90, day0), day0)
        _insert_scan(self.app, _make_scan("SC-ACT-3", "message", "msg", "Medium", 40, day2), day2)
        _insert_scan(self.app, _make_scan("SC-ACT-4", "email", "mail", "Low", 3, day6), day6)

        with self.app.app_context():
            stats = get_dashboard_stats(days=7)

        self.assertEqual(len(stats["activity"]), 7)
        counts = [p["count"] for p in stats["activity"]]
        self.assertEqual(counts[0], 1)  # 6 days ago
        self.assertEqual(counts[4], 1)  # 2 days ago
        self.assertEqual(counts[6], 2)  # today
        self.assertIn(0, counts)
        self.assertEqual(stats["activity_max"], 2)

    def test_recent_scans_limit_and_detail_link(self):
        for i in range(6):
            ts = (datetime.now() - timedelta(minutes=i)).strftime("%Y-%m-%d %H:%M:%S")
            _insert_scan(self.app, _make_scan(f"SC-REC-{i}", "message", f"pesan {i} token=abc123456", "Low", i, ts), ts)

        with self.app.app_context():
            stats = get_dashboard_stats(recent_limit=5)
        self.assertEqual(len(stats["recent_scans"]), 5)
        self.assertEqual(stats["recent_scans"][0]["id"], "SC-REC-0")

        response = self.client.get("/")
        body = response.get_data(as_text=True)
        self.assertIn("/history/SC-REC-0", body)
        self.assertNotIn("abc123456", body)

    def test_unknown_risk_level_is_handled_safely(self):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        # Simulate a legacy/unexpected row directly (save_scan only accepts known levels).
        with self.app.app_context():
            with get_db().connection() as connection:
                connection.execute(
                    """
                    INSERT INTO scans (id, scan_type, content, risk_score, risk_level, engine, engine_version, explanation, recommendations, category_scores, module_summary, finding_count, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    ("SC-UNK-1", "url", "https://x.test", 99, "Critical", "test-engine", "1.0.0", "x", "[]", "[]", "[]", 0, ts),
                )
        _insert_scan(self.app, _make_scan("SC-LOW-OK", "url", "https://ok.test", "Low", 1, ts), ts)

        with self.app.app_context():
            stats = get_dashboard_stats()
        self.assertEqual(stats["total_scans"], 2)
        self.assertEqual(stats["unknown_risk"], 1)
        self.assertEqual(stats["threats_detected"], 0) # unknown not counted as medium/high
        self.assertEqual(stats["low_risk"], 1)

        response = self.client.get("/")
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("tidak dikenal", body.lower())

    def test_dashboard_route_no_division_by_zero_and_no_sample_banner(self):
        response = self.client.get("/")
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("DATA SAMPEL", body)
        self.assertNotIn("sample_notice", body)


if __name__ == "__main__":
    unittest.main()
