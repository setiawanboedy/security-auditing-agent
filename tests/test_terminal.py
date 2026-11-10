import pytest
from starlette.testclient import TestClient
from src.api.main import app

client = TestClient(app)


def test_terminal_page_renders_html():
    response = client.get("/terminal")
    assert response.status_code == 200
    assert "xterm.js" in response.text
    assert "AGY Web Terminal" in response.text
    assert "Launch AGY Login" in response.text
    assert "text/html" in response.headers["content-type"]

