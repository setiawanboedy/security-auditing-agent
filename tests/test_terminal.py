from unittest.mock import patch
import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from src.api.main import app

client = TestClient(app)


def test_terminal_page_renders_html():
    response = client.get("/terminal")
    assert response.status_code == 200
    assert "xterm.js" in response.text
    assert "AGY Web Terminal" in response.text
    assert "Launch AGY Login" in response.text
    assert "text/html" in response.headers["content-type"]


def test_terminal_websocket_rejects_unauthorized_when_token_set():
    with patch("src.api.auth.settings.dashboard_auth_token", "term-secret-123"):
        with pytest.raises(WebSocketDisconnect) as exc:
            with client.websocket_connect("/ws/terminal"):
                pass
        assert exc.value.code == 1008


def test_terminal_disabled_via_env_blocks_http_and_ws(monkeypatch):
    monkeypatch.setenv("ENABLE_WEB_TERMINAL", "false")

    http_res = client.get("/terminal")
    assert http_res.status_code == 403
    assert "ENABLE_WEB_TERMINAL=false" in http_res.json()["detail"]

    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect("/ws/terminal"):
            pass
    assert exc.value.code == 1008

    agy_status = client.get("/api/agy/status")
    assert agy_status.status_code == 200
    assert agy_status.json()["terminal_enabled"] is False

    dash_res = client.get("/")
    assert dash_res.status_code == 200
    assert "terminalEnabled: false" in dash_res.text

