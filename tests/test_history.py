"""Tests for scan history persistence, retrieval, filtering, and redaction."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import config
from app import create_app
from app.database import get_db, get_scan, list_scans, save_scan
from app.detection import analyze


PHISHING_MESSAGE = (
    "Selamat! Anda menang undian. Klik http://bit.ly/abc dan kirim OTP untuk "
    "klaim hadiah."
)

BENIGN_MESSAGE = "Halo, rapat kita besok jam 10 di ruang meeting. Terima kasih."


def _save(app, scan_type: str, content: str) -> str:
    with app.app_context():
        result = analyze(scan_type, content)
        scan_id = save_scan(result)
        assert scan_id is not None, "expected scan to be persisted"
        return scan_id


class HistoryPersistenceTests(unittest.TestCase):
    def setUp(self):
        from conftest import CsrfTestClient

        self.app = create_app("config.TestingConfig")
        self.app.test_client_class = CsrfTestClient
        self.client = self.app.test_client()

    def test_valid_scan_is_saved_and_retrieved_with_findings(self):
        scan_id = _save(self.app, "message", PHISHING_MESSAGE)

        with self.app.app_context():
            stored = get_scan(scan_id)

        self.assertIsNotNone(stored)
        self.assertEqual(stored["scan_type"], "message")
        self.assertEqual(stored["risk_level"], "High")
        self.assertGreater(stored["risk_score"], 0)
        self.assertTrue(stored["risk_assessed"])
        self.assertGreater(stored["finding_count"], 0)
        self.assertEqual(
            stored["finding_count"], len(stored["findings"])
        )
        self.assertTrue(stored["recommendations"])
        self.assertTrue(stored["explanation"])

    def test_scan_post_auto_saves_and_history_updates_immediately(self):
        response = self.client.post(
            "/scan",
            data={
                "scan_type": "message",
                "message_input": PHISHING_MESSAGE,
                "save_history": "1",
            },
        )
        self.assertEqual(response.status_code, 200)

        with self.app.app_context():
            history = list_scans()

        self.assertEqual(history["total"], 1)
        item = history["items"][0]
        self.assertEqual(item["scan_type"], "message")
        self.assertEqual(item["risk_level"], "High")

    def test_url_can_opt_out_of_history(self):
        response = self.client.post(
            "/scan",
            data={
                "scan_type": "url",
                "url_input": "https://example.com/news",
                "save_history": "0",
            },
        )
        self.assertEqual(response.status_code, 200)

        with self.app.app_context():
            history = list_scans()

        self.assertEqual(history["total"], 0)

    def test_email_and_message_are_not_saved_without_consent(self):
        email = self.client.post(
            "/scan",
            data={
                "scan_type": "email",
                "email_input": "OTP 123456, transfer sekarang ke rekening 1234567890.",
            },
        )
        message = self.client.post(
            "/scan",
            data={
                "scan_type": "message",
                "message_input": PHISHING_MESSAGE,
            },
        )

        self.assertEqual(email.status_code, 200)
        self.assertEqual(message.status_code, 200)

        with self.app.app_context():
            history = list_scans()

        self.assertEqual(history["total"], 0)

    def test_email_is_saved_with_explicit_consent(self):
        response = self.client.post(
            "/scan",
            data={
                "scan_type": "email",
                "email_input": PHISHING_MESSAGE,
                "save_history": "1",
            },
        )
        self.assertEqual(response.status_code, 200)

        with self.app.app_context():
            history = list_scans()

        self.assertEqual(history["total"], 1)
        self.assertEqual(history["items"][0]["scan_type"], "email")

    def test_invalid_and_unassessable_input_is_not_saved(self):
        empty = self.client.post(
            "/scan", data={"scan_type": "url", "url_input": "   "}
        )
        script = self.client.post(
            "/scan",
            data={"scan_type": "url", "url_input": "javascript:alert(1)"},
        )

        self.assertIn(
            "Input tidak dapat dianalisis",
            empty.get_data(as_text=True),
        )
        self.assertIn("Tidak dinilai", script.get_data(as_text=True))

        with self.app.app_context():
            history = list_scans()

        self.assertEqual(history["total"], 0)

    def test_sensitive_values_are_redacted_before_storage(self):
        content = (
            "OTP 654321 jangan dibagikan. Password: rahasia123. "
            "Token: abcdef1234567890. Rekening 1234567890123. "
            "Hubungi budi.santoso@example.com atau 081234567890."
        )
        scan_id = _save(self.app, "message", content)

        with self.app.app_context():
            database = get_db()
            with database.connection() as connection:
                row = connection.execute(
                    "SELECT content FROM scans WHERE id = ?", (scan_id,)
                ).fetchone()
            stored = get_scan(scan_id)

        stored_text = row["content"]
        self.assertNotIn("654321", stored_text)
        self.assertNotIn("rahasia123", stored_text)
        self.assertNotIn("abcdef1234567890", stored_text)
        self.assertNotIn("1234567890123", stored_text)
        self.assertNotIn("budi.santoso@example.com", stored_text)
        self.assertNotIn("081234567890", stored_text)
        self.assertIn("[DISENSOR]", stored_text)
        self.assertIn("****0123", stored_text)

        evidence = " ".join(
            finding["evidence"] for finding in stored["findings"]
        )
        self.assertNotIn("654321", evidence)
        self.assertNotIn("rahasia123", evidence)


class HistoryQueryTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("config.TestingConfig")
        self.client = self.app.test_client()

    def test_search_and_filters(self):
        _save(self.app, "message", PHISHING_MESSAGE)
        _save(self.app, "message", "Pesan unikata untuk rapat internal.")
        _save(self.app, "url", "https://example.com/news")

        with self.app.app_context():
            by_type = list_scans(scan_type="message")
            by_risk = list_scans(risk_level="high")
            by_search = list_scans(q="unikata")

        self.assertEqual(by_type["total"], 2)
        self.assertGreaterEqual(by_risk["total"], 1)
        self.assertTrue(
            all(item["risk_level"] == "High" for item in by_risk["items"])
        )
        self.assertEqual(by_search["total"], 1)
        self.assertIn("unikata", by_search["items"][0]["target"])

    def test_pagination(self):
        for index in range(12):
            _save(self.app, "message", f"Pesan rapat nomor {index} besok.")

        with self.app.app_context():
            first = list_scans(page=1, per_page=5)
            second = list_scans(page=2, per_page=5)
            last = list_scans(page=3, per_page=5)

        self.assertEqual(first["total"], 12)
        self.assertEqual(first["pages"], 3)
        self.assertEqual(len(first["items"]), 5)
        self.assertTrue(first["has_next"])
        self.assertFalse(first["has_prev"])
        self.assertEqual(len(second["items"]), 5)
        self.assertTrue(second["has_prev"])
        self.assertEqual(len(last["items"]), 2)
        self.assertFalse(last["has_next"])
        self.assertNotEqual(first["items"][0]["id"], second["items"][0]["id"])

    def test_history_page_empty_state(self):
        response = self.client.get("/history")
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Belum ada riwayat pemindaian", body)

    def test_history_page_filters_and_detail_link(self):
        scan_id = _save(self.app, "message", PHISHING_MESSAGE)

        listing = self.client.get("/history?q=undian&type=message&risk=high")
        body = listing.get_data(as_text=True)
        self.assertEqual(listing.status_code, 200)
        self.assertIn(scan_id, body)
        self.assertIn(f"/history/{scan_id}", body)

    def test_detail_page_renders_saved_analysis(self):
        scan_id = _save(self.app, "message", PHISHING_MESSAGE)

        response = self.client.get(f"/history/{scan_id}")
        body = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn("Indikator Terdeteksi", body)
        self.assertIn("Penjelasan Analisis", body)
        self.assertIn("Rekomendasi Keamanan", body)
        self.assertIn("RIWAYAT TERSIMPAN", body)

    def test_unknown_detail_returns_404(self):
        response = self.client.get("/history/SC-TIDAK-ADA")
        self.assertEqual(response.status_code, 404)


class HistoryRestartTests(unittest.TestCase):
    def test_history_persists_across_app_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "history.db"

            class FileConfig(config.TestingConfig):
                SQLALCHEMY_DATABASE_URI = (
                    f"sqlite:///{database_path.as_posix()}"
                )

            first_app = create_app(FileConfig)
            scan_id = _save(first_app, "message", PHISHING_MESSAGE)

            second_app = create_app(FileConfig)
            with second_app.app_context():
                history = list_scans()
                stored = get_scan(scan_id)

            self.assertEqual(history["total"], 1)
            self.assertEqual(history["items"][0]["id"], scan_id)
            self.assertIsNotNone(stored)


if __name__ == "__main__":
    unittest.main()
