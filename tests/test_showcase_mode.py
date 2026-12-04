from unittest.mock import patch
from starlette.testclient import TestClient

from src.api.main import app


def test_public_showcase_mode_allows_readonly_and_blocks_mutations():
    client = TestClient(app)
    with patch("src.api.auth.settings.dashboard_auth_token", "prod-admin-secret"), \
         patch("src.api.auth.settings.public_showcase_mode", True):
        # 1. Anonymous visitor gets read-only dashboard & analytics (no 401 wall!)
        assert client.get("/").status_code == 200
        assert client.get("/api/analytics/overview").status_code == 200
        assert client.get("/api/analytics/llm").status_code == 200
        assert client.get("/api/analytics/evals").status_code == 200
        assert client.get("/api/scan/recent").status_code == 200
        assert client.get("/api/runs").status_code == 200
        assert client.get("/api/github/status").status_code == 200

        session = client.get("/api/auth/session")
        assert session.status_code == 200
        assert session.json() == {
            "auth_required": True,
            "is_admin": False,
            "public_showcase_mode": True,
        }

        # 2. All write/mutation & sensitive endpoints remain strictly protected (401)
        assert client.post("/scan/dispatch", json={"repo_url": "https://github.com/org/repo.git"}).status_code == 401
        assert client.delete("/api/runs/nonexistent").status_code == 401
        assert client.post("/api/github/disconnect").status_code == 401
        assert client.get("/api/github/repos").status_code == 401
        assert client.get("/api/schedule/repos").status_code == 401
        assert client.get("/terminal").status_code == 401

        # 3. Admin unlock rejects invalid token and accepts valid token via HttpOnly cookie
        bad_unlock = client.post("/api/auth/unlock", json={"token": "wrong-token"})
        assert bad_unlock.status_code == 401

        ok_unlock = client.post("/api/auth/unlock", json={"token": "prod-admin-secret"})
        assert ok_unlock.status_code == 200
        assert ok_unlock.json()["is_admin"] is True
        assert "secbot_auth=prod-admin-secret" in ok_unlock.headers.get("set-cookie", "")

        # 4. Unlocked session now has full admin access
        session_unlocked = client.get("/api/auth/session")
        assert session_unlocked.status_code == 200
        assert session_unlocked.json()["is_admin"] is True
        assert client.get("/api/github/repos").status_code == 200

        # 5. Lock returns back to read-only showcase mode
        lock_res = client.post("/api/auth/logout")
        assert lock_res.status_code == 200
        assert client.get("/api/auth/session").json()["is_admin"] is False
        assert client.get("/api/github/repos").status_code == 401
