import pytest
from starlette.testclient import TestClient
from src.api.main import app

client = TestClient(app)


def test_github_status_disconnected_by_default():
    response = client.get("/api/github/status")
    assert response.status_code == 200
    data = response.json()
    assert "connected" in data


def test_github_connect_empty_token():
    response = client.post("/api/github/connect", json={"token": "   "})
    assert response.status_code == 400


def test_github_disconnect():
    response = client.post("/api/github/disconnect")
    assert response.status_code == 200
    assert response.json()["status"] == "disconnected"


def test_github_repos_endpoint():
    response = client.get("/api/github/repos")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_github_oauth_login_not_configured(monkeypatch):
    from src.config import settings
    monkeypatch.setattr(settings, "github_client_id", None)
    response = client.get("/api/github/oauth/login", follow_redirects=False)
    assert response.status_code == 302
    assert "github_error" in response.headers.get("location")


def test_github_oauth_login_configured(monkeypatch):
    from src.config import settings
    monkeypatch.setattr(settings, "github_client_id", "dummy-client-123")
    response = client.get("/api/github/oauth/login", follow_redirects=False)
    assert response.status_code == 307
    location = response.headers.get("location")
    assert "github.com/login/oauth/authorize" in location
    assert "client_id=dummy-client-123" in location


def test_github_oauth_callback_error():
    response = client.get("/api/github/oauth/callback?error=access_denied", follow_redirects=False)
    assert response.status_code == 302
    assert "github_error=access_denied" in response.headers.get("location")


def test_github_reload_env_endpoint():
    response = client.post("/api/github/reload-env")
    assert response.status_code == 200
    assert "status" in response.json() or "connected" in response.json()


def test_github_token_disk_persistence(tmp_path, monkeypatch):
    from src.api.github_routes import _save_persistent_token, _get_active_token, _clear_persistent_token
    from src.config import settings

    test_file = tmp_path / "github_token"
    monkeypatch.setattr("src.api.github_routes._get_persistent_token_paths", lambda: [test_file])

    # 1. Save token
    _save_persistent_token("ghp_mock_persistent_token_123", method="oauth")
    assert test_file.exists()
    assert test_file.read_text(encoding="utf-8") == "ghp_mock_persistent_token_123"

    # 2. Simulate container restart (in-memory cleared)
    settings.github_token = None
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    recovered = _get_active_token()
    assert recovered == "ghp_mock_persistent_token_123"

    # 3. Disconnect clears disk file
    _clear_persistent_token()
    assert not test_file.exists()



