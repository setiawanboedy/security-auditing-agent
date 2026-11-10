import pytest
from starlette.testclient import TestClient
from src.api.main import app, RUNS_STORE

client = TestClient(app)


def test_dashboard_page_renders_html():
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Security Bot Control Panel" in response.text
    assert "AI Reasoning Engine" in response.text
    assert "Trigger Autonomous Audit" in response.text

    # Test /dashboard route
    res_dash = client.get("/dashboard")
    assert res_dash.status_code == 200


def test_get_agy_status():
    response = client.get("/api/agy/status")
    assert response.status_code == 200
    data = response.json()
    assert "provider" in data
    assert "connected" in data
    assert "model" in data
    assert data["model"] == "gemini-3.8-flash"


def test_start_agy_auth():
    response = client.post("/api/agy/auth/start")
    assert response.status_code == 200
    data = response.json()
    assert "status" in data
    assert "auth_url" in data


def test_get_recent_scans():
    RUNS_STORE["test-run-recent"] = {
        "run_id": "test-run-recent",
        "repo_name": "sample-vulnerable-nextjs",
        "status": "COMPLETED",
        "detected_vulns": []
    }
    response = client.get("/api/scan/recent")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert any(r["run_id"] == "test-run-recent" for r in data)
