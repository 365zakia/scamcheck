"""Flask integration and security tests for the Threat Scanner."""

import pytest


VALID_URL = "https://www.example.com/"
HIGH_RISK_URL = (
    "http://paypal.com.a.b.c.evil.xyz/login/verify/account/update/bonus?otp=transfer"
)


def test_scanner_page_marks_url_as_active_and_other_channels_unavailable(client):
    response = client.get("/scanner")

    assert response.status_code == 200
    assert b"Static URL Analysis" in response.data
    assert b"Analisis URL" in response.data
    assert b"Belum tersedia" in response.data


def test_analysis_result_without_scan_shows_empty_state(client):
    response = client.get("/analysis-result")

    assert response.status_code == 200
    assert b"Belum ada hasil analisis" in response.data
    assert b"PRATINJAU SAMPEL" not in response.data


def test_post_scan_returns_real_low_risk_result(client):
    response = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": VALID_URL},
    )

    assert response.status_code == 200
    assert b"Analysis Result" in response.data
    assert b"Tidak ada indikator mencurigakan" in response.data
    assert b"Risiko Rendah" in response.data
    assert b"Tidak ada indikator yang aktif" in response.data
    assert b"PRATINJAU SAMPEL" not in response.data


def test_post_scan_returns_real_medium_risk_result(client):
    response = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": "http://192.168.10.5/login/verify"},
    )

    assert response.status_code == 200
    assert b"Risiko Sedang" in response.data
    assert b"Hostname berupa alamat IP" in response.data
    assert b"Status: Terdeteksi" in response.data


def test_post_scan_returns_real_high_risk_result(client):
    response = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": HIGH_RISK_URL},
    )

    assert response.status_code == 200
    assert b"Risiko Tinggi" in response.data
    assert b"Peniruan nama merek" in response.data
    assert b"Bukti:" in response.data
    assert b"Status: Terdeteksi" in response.data
    assert b"Pemeriksaan yang Dijalankan" in response.data
    assert b"Kontribusi Skor per Kelompok" in response.data


def test_post_scan_invalid_url_returns_error_state(client):
    response = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": "javascript:alert(1)"},
    )

    assert response.status_code == 400
    assert b"Input tidak valid" in response.data
    assert b"Tidak ada skor risiko" in response.data
    assert b"javascript" in response.data


def test_post_scan_empty_input_returns_error_state(client):
    response = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": ""},
    )

    assert response.status_code == 400
    assert b"URL tidak boleh kosong" in response.data


def test_non_url_channel_is_explicitly_unavailable(client):
    response = client.post(
        "/scan",
        data={"scan_type": "email", "email_input": "test@example.com"},
    )

    assert response.status_code == 400
    assert b"Belum tersedia" in response.data
    assert b"Threat Scanner" in response.data
    assert b"Pemindaian Email belum tersedia" in response.data


def test_api_scan_returns_json_result(client):
    response = client.post(
        "/api/scan",
        json={"scan_type": "url", "url_input": HIGH_RISK_URL},
    )

    assert response.status_code == 200
    data = response.get_json()
    assert data["analysis_status"] == "completed"
    assert data["risk_level"] == "High"
    assert 60 <= data["risk_score"] <= 100
    assert data["scanned_url"].startswith("http://paypal.com")
    assert len(data["indicators"]) >= 3
    assert all(item["status"] == "detected" for item in data["indicators"])
    assert len(data["checks"]) == 9
    assert data["recommendations"]


def test_api_scan_invalid_json_input(client):
    response = client.post(
        "/api/scan",
        json={"scan_type": "url", "url_input": "not a url"},
    )

    assert response.status_code == 400
    data = response.get_json()
    assert data["analysis_status"] == "invalid"
    assert data["risk_score"] is None
    assert data["error_code"] == "whitespace"


def test_api_scan_non_url_channel(client):
    response = client.post(
        "/api/scan",
        json={"scan_type": "message", "message_input": "hello"},
    )

    assert response.status_code == 400
    data = response.get_json()
    assert data["analysis_status"] == "unavailable"


def test_internal_error_is_reported_without_traceback(client, monkeypatch):
    def fail(_raw):
        raise RuntimeError("simulated engine failure")

    monkeypatch.setattr("app.services.scan_service.analyze_url", fail)

    response = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": VALID_URL},
    )

    assert response.status_code == 500
    assert b"Gagal dianalisis" in response.data
    assert b"Traceback" not in response.data
    assert b"simulated engine failure" not in response.data


def test_invalid_url_preview_redacts_credentials(client):
    response = client.post(
        "/scan",
        data={
            "scan_type": "url",
            "url_input": "https://user:topsecret@example.com:abc/login",
        },
    )

    assert response.status_code == 400
    assert b"topsecret" not in response.data
    assert b"https://[redacted]@example.com:abc/login" in response.data


def test_input_is_escaped_in_error_preview(client):
    payload = "<script>alert(1)</script>"
    response = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": payload},
    )

    assert response.status_code == 400
    assert payload.encode() not in response.data
    assert b"&lt;script&gt;" in response.data


def test_userinfo_is_not_rendered(client):
    response = client.post(
        "/scan",
        data={
            "scan_type": "url",
            "url_input": "https://user:topsecret@example.com/login",
        },
    )

    assert response.status_code == 200
    assert b"topsecret" not in response.data
    assert b"https://example.com/login" in response.data


@pytest.mark.parametrize("url", [VALID_URL, "http://192.168.1.10/login/verify"])
def test_scan_does_not_attempt_network_access(client, url):
    # The autouse block_network fixture fails if any socket call is attempted.
    response = client.post(
        "/scan",
        data={"scan_type": "url", "url_input": url},
    )
    assert response.status_code == 200
