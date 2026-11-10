import pytest
from starlette.testclient import TestClient
from src.api.main import app, RUNS_STORE


client = TestClient(app)


def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "security-agent-core"


def test_dispatch_and_get_status():
    payload = {
        "repo_url": "https://github.com/example-org/sample-app.git",
        "target_branch": "main"
    }
    dispatch_res = client.post("/scan/dispatch", json=payload)
    assert dispatch_res.status_code == 200
    dispatch_data = dispatch_res.json()
    assert "run_id" in dispatch_data
    assert dispatch_data["status"] == "QUEUED"
    assert dispatch_data["repo_name"] == "sample-app"

    run_id = dispatch_data["run_id"]

    # Verify status query
    status_res = client.get(f"/scan/status/{run_id}")
    assert status_res.status_code == 200
    status_data = status_res.json()
    assert status_data["repo_name"] == "sample-app"


def test_handle_human_callback_approved():
    run_id = "test-run-123"
    RUNS_STORE[run_id] = {
        "run_id": run_id,
        "repo_name": "sample-app",
        "repo_url": "https://github.com/example/sample-app.git",
        "status": "AWAITING_APPROVAL",
        "state": {
            "repo_url": "https://github.com/example/sample-app.git",
            "repo_name": "sample-app",
            "target_branch": "main",
            "work_dir": "/tmp/sample-app",
            "active_vuln": {
                "vuln_id": "CVE-2024-21538",
                "source": "trivy",
                "severity": "HIGH",
                "target_file": "package.json",
                "description": "Predictable ID"
            },
            "generated_diff": "--- package.json\n+++ package.json"
        }
    }

    callback_payload = {
        "run_id": run_id,
        "vuln_id": "CVE-2024-21538",
        "approved": True
    }
    response = client.post("/remediate/callback", json=callback_payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "approved"
    assert "pr_url" in data
    assert RUNS_STORE[run_id]["status"] == "PR_CREATED"


def test_handle_human_callback_rejected():
    run_id = "test-run-456"
    RUNS_STORE[run_id] = {
        "run_id": run_id,
        "repo_name": "sample-app",
        "status": "AWAITING_APPROVAL",
        "state": {}
    }

    callback_payload = {
        "run_id": run_id,
        "vuln_id": "CVE-2024-21538",
        "approved": False,
        "feedback": "False positive"
    }
    response = client.post("/remediate/callback", json=callback_payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "rejected"
    assert RUNS_STORE[run_id]["status"] == "REJECTED"
