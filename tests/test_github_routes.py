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
    assert "prompt=select_account" in location


def test_github_logout_revokes_oauth_grant_and_clears_session(monkeypatch, tmp_path):
    from unittest.mock import AsyncMock
    import src.api.github_routes as gh_routes
    from src.config import settings

    token_file = tmp_path / "github_token"
    monkeypatch.setattr(gh_routes, "_get_persistent_token_paths", lambda: [token_file])
    monkeypatch.setattr("src.api.auth.settings.dashboard_auth_token", None)
    monkeypatch.setattr(settings, "github_client_id", "dummy-client-123")
    monkeypatch.setattr(settings, "github_client_secret", "dummy-secret-456")

    gh_routes._save_persistent_token("gho_active_oauth_token", method="oauth")
    monkeypatch.setattr(settings, "github_token", "gho_active_oauth_token")

    revoke_mock = AsyncMock()
    monkeypatch.setattr(gh_routes, "_revoke_github_oauth_grant", revoke_mock)

    resp = client.post("/api/github/logout")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "disconnected"
    assert data["logged_out"] is True
    assert not token_file.exists()
    assert settings.github_token is None
    revoke_mock.assert_awaited_once_with("gho_active_oauth_token")
    monkeypatch.setattr(gh_routes, "DISCONNECTED_BY_USER", False)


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


def test_github_status_empty_env_does_not_fallback_to_env_file_or_message(tmp_path, monkeypatch):
    import src.api.github_routes as gh_routes
    from src.config import settings

    # Simulate an unrelated .env file on disk while active GITHUB_TOKEN is empty
    env_dir = tmp_path / "app"
    env_dir.mkdir(parents=True, exist_ok=True)
    (env_dir / ".env").write_text("GITHUB_TOKEN=ghp_should_not_autoload\n", encoding="utf-8")

    monkeypatch.setattr(settings, "github_token", "")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(gh_routes, "_get_persistent_token_paths", lambda: [tmp_path / "no_token"])
    monkeypatch.setattr(gh_routes, "DISCONNECTED_BY_USER", False)
    monkeypatch.setattr(gh_routes, "ACTIVE_AUTH_METHOD", None)

    response = client.get("/api/github/status")
    assert response.status_code == 200
    data = response.json()
    assert data["connected"] is False
    assert data["auth_method"] is None
    assert "sign in with your GitHub account" in data["message"]
    assert ".env" not in data["message"]


def test_github_disconnect_stays_disconnected_even_if_env_token_exists(monkeypatch, tmp_path):
    import src.api.github_routes as gh_routes
    from src.config import settings

    monkeypatch.setattr(gh_routes, "_get_persistent_token_paths", lambda: [tmp_path / "github_token"])
    monkeypatch.setattr(settings, "github_token", "ghp_initial_env_token")

    disc = client.post("/api/github/disconnect")
    assert disc.status_code == 200

    status_res = client.get("/api/github/status")
    assert status_res.status_code == 200
    assert status_res.json()["connected"] is False
    assert ".env" not in status_res.json()["message"]

    # Clean up state for any subsequent tests
    monkeypatch.setattr(gh_routes, "DISCONNECTED_BY_USER", False)


def test_github_oauth_callback_rejects_missing_or_invalid_csrf_state(monkeypatch):
    from src.config import settings
    monkeypatch.setattr(settings, "github_client_id", "dummy-client-123")
    monkeypatch.setattr(settings, "github_client_secret", "dummy-secret-456")

    # Missing state parameter must be rejected before token exchange
    res_missing = client.get("/api/github/oauth/callback?code=fake-code", follow_redirects=False)
    assert res_missing.status_code == 302
    assert "Invalid+or+expired+OAuth+state" in res_missing.headers.get("location", "")

    # Forged state parameter must also be rejected
    res_forged = client.get("/api/github/oauth/callback?code=fake-code&state=forged-csrf-state", follow_redirects=False)
    assert res_forged.status_code == 302
    assert "Invalid+or+expired+OAuth+state" in res_forged.headers.get("location", "")




