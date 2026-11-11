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


def test_cancel_agy_auth():
    response = client.post("/api/agy/auth/cancel")
    assert response.status_code == 200
    assert response.json()["status"] == "cancelled"


def test_submit_agy_auth_validation():
    # Empty code
    res_empty = client.post("/api/agy/auth/submit", json={"code": ""})
    assert res_empty.status_code == 400

    # No active session
    res_no_sess = client.post("/api/agy/auth/submit", json={"code": "dummy-auth-code"})
    assert res_no_sess.status_code == 400
    assert "No active authentication session" in res_no_sess.json()["detail"]


def test_logout_agy(monkeypatch, tmp_path):
    from pathlib import Path
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    gem_dir = tmp_path / ".gemini"
    gem_dir.mkdir(parents=True, exist_ok=True)
    (gem_dir / "jetski-standalone-oauth-token").write_text("oauth-token-dummy-payload-1234567890")

    response = client.post("/api/agy/logout")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "logged_out"
    assert data["tokens_cleared"] >= 1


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


def test_has_valid_gemini_token_persistence(tmp_path, monkeypatch):
    from src.api.dashboard import _has_valid_gemini_token, _AGY_PROBE_CACHE
    import subprocess

    _AGY_PROBE_CACHE["last_checked"] = 0.0

    monkeypatch.setattr("src.api.dashboard.ensure_dbus_and_keyring", lambda: None)
    monkeypatch.setattr("src.api.dashboard._get_gemini_dirs", lambda: [tmp_path])

    # Case 1: Empty environment & CLI reports not logged in
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr("src.api.dashboard.subprocess.run", lambda *args, **kwargs: subprocess.CompletedProcess(args, 1, stdout=b"", stderr=b"Error: Please sign in to view available models."))
    assert not _has_valid_gemini_token(force_probe=True)

    # Case 2: CLI probe reports logged in (exit code 0)
    monkeypatch.setattr("src.api.dashboard.subprocess.run", lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, stdout=b"gemini-3.8-flash\n", stderr=b""))
    assert _has_valid_gemini_token(force_probe=True)

    # Case 3: API key in env
    monkeypatch.setattr("src.api.dashboard.subprocess.run", lambda *args, **kwargs: subprocess.CompletedProcess(args, 1, stdout=b"", stderr=b"Error: Please sign in"))
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaSy_real_gemini_api_key_valid_12345")
    assert _has_valid_gemini_token(force_probe=True)


def test_dashboard_delete_and_clear_scans():
    RUNS_STORE["test-scan-finish"] = {
        "run_id": "test-scan-finish",
        "repo_name": "sample-repo",
        "status": "COMPLETED"
    }
    RUNS_STORE["test-scan-running"] = {
        "run_id": "test-scan-running",
        "repo_name": "sample-repo",
        "status": "RUNNING"
    }

    # Delete single completed scan
    res_del = client.delete("/api/scan/test-scan-finish")
    assert res_del.status_code == 200
    assert res_del.json()["status"] == "deleted"
    assert "test-scan-finish" not in RUNS_STORE

    # Cannot delete running scan
    res_err = client.delete("/api/scan/test-scan-running")
    assert res_err.status_code == 400

    # Clear finished scans
    RUNS_STORE["test-scan-stopped"] = {
        "run_id": "test-scan-stopped",
        "repo_name": "sample-repo",
        "status": "STOPPED"
    }
    res_clear = client.post("/api/scan/clear")
    assert res_clear.status_code == 200
    assert "test-scan-stopped" not in RUNS_STORE
    assert "test-scan-running" in RUNS_STORE




