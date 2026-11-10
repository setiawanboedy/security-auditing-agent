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

