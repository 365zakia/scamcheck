"""Tests for Scam Intelligence educational page."""

from __future__ import annotations

import unittest

from app import create_app


class ScamIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("config.TestingConfig")
        self.client = self.app.test_client()

    def test_intelligence_route_accessible(self):
        response = self.client.get("/intelligence")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("Scam Intelligence", body)  # sidebar label present in page layout
        self.assertIn("Kenali pola scam digital yang umum di Indonesia", body)

    def test_six_categories_rendered(self):
        response = self.client.get("/intelligence")
        body = response.get_data(as_text=True)
        for name in [
            "Perbankan Palsu",
            "Scam Pengiriman",
            "Scam E-Wallet",
            "Lowongan Kerja Palsu",
            "Scam Hadiah",
            "Penyamaran Instansi Pemerintah",
        ]:
            self.assertIn(name, body)
        self.assertEqual(body.count('class="card intel-card"'), 6)

    def test_search_and_filter_controls_present(self):
        response = self.client.get("/intelligence")
        body = response.get_data(as_text=True)
        self.assertIn('id="intelSearch"', body)
        self.assertIn('id="intelCategoryFilter"', body)
        self.assertIn('value="all">Semua kategori', body)
        self.assertIn('id="intelReset"', body)
        # combined-use support is client-side; ensure searchable data attributes exist
        self.assertIn('data-category-id="perbankan-palsu"', body)
        self.assertIn('data-search="', body)

    def test_accordion_details_and_educational_sections_present(self):
        response = self.client.get("/intelligence")
        body = response.get_data(as_text=True)
        self.assertIn('<details class="intel-details">', body)
        self.assertIn('Lihat detail edukasi', body)
        self.assertIn('Contoh modus (ilustrasi aman)', body)
        self.assertIn('Tanda bahaya yang perlu diperhatikan', body)
        self.assertIn('Langkah pencegahan', body)
        self.assertIn('Jika sudah terlanjur menjadi korban', body)
        self.assertIn('Sumber resmi', body)

    def test_reference_links_are_official_and_visible(self):
        response = self.client.get("/intelligence")
        body = response.get_data(as_text=True)
        for url in [
            "https://www.ojk.go.id/",
            "https://iasc.ojk.go.id/",
            "https://www.komdigi.go.id/",
            "https://www.bi.go.id/",
        ]:
            self.assertIn(url, body)
        # no fake internal sample report link used as reference
        self.assertNotIn("example-login-secure", body)

    def test_empty_state_and_consistency_text_present(self):
        response = self.client.get("/intelligence")
        body = response.get_data(as_text=True)
        self.assertIn('id="intelEmptyState"', body)
        self.assertIn('Tidak ada kategori yang cocok.', body)
        self.assertIn('REFERENSI EDUKASI', body)
        self.assertIn('bukan hasil deteksi otomatis', body.lower())
        # should not use old sample banner label for intelligence page
        self.assertNotIn('DATA SAMPEL</span><p>{{ intelligence.sample_notice }}', body)


if __name__ == "__main__":
    unittest.main()
