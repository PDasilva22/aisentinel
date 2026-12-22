"""Tests for the dashboard API."""

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from aisentinel.dashboard.backend import app


@pytest.fixture
def client():
    return TestClient(app, base_url="http://localhost")


def test_page_and_assets(client):
    assert "AISentinel" in client.get("/").text
    assert client.get("/static/dashboard.js").status_code == 200


def test_scan_is_saved(client, tmp_path):
    (tmp_path / "app.py").write_text('API_KEY = "abcd1234efgh"')
    body = client.post("/api/scan", json={"target": str(tmp_path)}).json()
    assert (body["high"], body["findings_count"]) == (1, 1)
    assert client.get("/api/history").json()[0]["target"] == str(tmp_path)
    stats = client.get("/api/stats").json()
    assert (stats["total_scans"], stats["total_high"]) == (1, 1)


def test_other_scan_types_report_no_findings(client, tmp_path):
    for body in (
        {"scan_type": "redteam"},
        {"scan_type": "compliance", "target": str(tmp_path)},
    ):
        response = client.post("/api/scan", json=body)
        assert response.status_code == 200
        assert response.json()["findings_count"] == 0


def test_bad_requests(client):
    assert client.post("/api/scan", json={"target": "/no/such"}).status_code == 404
    assert client.post("/api/scan", json={}).status_code == 422
    body = {"scan_type": "compliance"}
    assert client.post("/api/scan", json=body).status_code == 422


def test_only_answers_to_this_machine(client):
    response = client.get("/api/history", headers={"host": "evil.example"})
    assert response.status_code == 400
