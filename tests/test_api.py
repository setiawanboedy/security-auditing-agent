from unittest.mock import AsyncMock, patch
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
    with patch("src.api.main.execute_agent_pipeline", new_callable=AsyncMock), \
         patch("src.api.main.persist_run", new_callable=AsyncMock):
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


def test_dashboard_auth_token_enforced_when_configured():
    with patch("src.api.auth.settings.dashboard_auth_token", "super-secret-token"):
        # /health remains accessible for container/load-balancer checks
        assert client.get("/health").status_code == 200

        # Protected endpoints reject missing or invalid tokens
        unauth = client.get("/")
        assert unauth.status_code == 401

        bad = client.get("/api/runs", headers={"Authorization": "Bearer wrong-token"})
        assert bad.status_code == 401

        # Bearer header or query param succeeds
        ok_bearer = client.get("/", headers={"Authorization": "Bearer super-secret-token"})
        assert ok_bearer.status_code == 200

        ok_query = client.get("/?token=super-secret-token")
        assert ok_query.status_code == 200
        assert "secbot_auth=super-secret-token" in ok_query.headers.get("set-cookie", "")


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


def test_delete_run_and_clear_runs():
    RUNS_STORE["test-run-completed"] = {
        "run_id": "test-run-completed",
        "repo_name": "sample-app",
        "status": "COMPLETED"
    }
    RUNS_STORE["test-run-active"] = {
        "run_id": "test-run-active",
        "repo_name": "sample-app",
        "status": "RUNNING"
    }

    # Cannot delete active run
    res_bad = client.delete("/api/runs/test-run-active")
    assert res_bad.status_code == 400

    # Can delete completed run
    res_del = client.delete("/api/runs/test-run-completed")
    assert res_del.status_code == 200
    assert res_del.json()["status"] == "deleted"
    assert "test-run-completed" not in RUNS_STORE

    # 404 for non-existent run
    res_404 = client.delete("/api/runs/non-existent-run")
    assert res_404.status_code == 404

    # Test clear finished runs
    RUNS_STORE["test-run-failed"] = {
        "run_id": "test-run-failed",
        "repo_name": "sample-app",
        "status": "FAILED"
    }
    res_clear = client.post("/api/runs/clear")
    assert res_clear.status_code == 200
    assert "test-run-failed" not in RUNS_STORE
    assert "test-run-active" in RUNS_STORE


def test_remediate_callback_requires_secret_when_configured():
    run_id = "test-run-cb-auth"
    RUNS_STORE[run_id] = {
        "run_id": run_id,
        "repo_name": "sample-app",
        "status": "AWAITING_APPROVAL",
        "state": {}
    }
    payload = {"run_id": run_id, "vuln_id": "CVE-2024-1", "approved": False}

    with patch("src.api.auth.settings.n8n_callback_secret", "cb-secret-xyz"):
        assert client.post("/remediate/callback", json=payload).status_code == 401
        assert client.post(
            "/remediate/callback",
            json=payload,
            headers={"X-Callback-Secret": "wrong"},
        ).status_code == 401
        ok = client.post(
            "/remediate/callback",
            json=payload,
            headers={"X-Callback-Secret": "cb-secret-xyz"},
        )
        assert ok.status_code == 200
        assert ok.json()["status"] == "rejected"


def test_telegram_webhook_validates_secret_token_header():
    payload = {"message": {"text": "/status", "chat": {"id": 12345}}}
    with patch("src.api.auth.settings.dashboard_auth_token", "dash-secret"), \
         patch("src.api.auth.settings.telegram_webhook_secret", "tg-hook-secret"), \
         patch("src.api.main.telegram_service.process_message", new_callable=AsyncMock):
        # Missing/invalid Telegram secret header must be rejected
        assert client.post("/api/telegram/webhook", json=payload).status_code == 401
        assert client.post(
            "/api/telegram/webhook",
            json=payload,
            headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"},
        ).status_code == 401
        # Valid Telegram secret header succeeds without needing dashboard token
        ok = client.post(
            "/api/telegram/webhook",
            json=payload,
            headers={"X-Telegram-Bot-Api-Secret-Token": "tg-hook-secret"},
        )
        assert ok.status_code == 200
        assert ok.json() == {"ok": True}


def test_dispatch_rejects_work_dir_path_traversal_and_isolates_per_run():
    with patch("src.api.main.execute_agent_pipeline", new_callable=AsyncMock), \
         patch("src.api.main.persist_run", new_callable=AsyncMock):
        bad = client.post(
            "/scan/dispatch",
            json={
                "repo_url": "https://github.com/example-org/sample-app.git",
                "work_dir": "/etc/passwd",
            },
        )
        assert bad.status_code == 400

        r1 = client.post("/scan/dispatch", json={"repo_url": "https://github.com/org/same.git"}).json()
        r2 = client.post("/scan/dispatch", json={"repo_url": "https://github.com/org/same.git"}).json()
        wd1 = RUNS_STORE[r1["run_id"]]["state"]["work_dir"]
        wd2 = RUNS_STORE[r2["run_id"]]["state"]["work_dir"]
        assert r1["run_id"] in wd1
        assert wd1 != wd2


def test_stop_preserves_pr_merged_and_pr_closed_terminal_states():
    RUNS_STORE["run-merged-1"] = {"run_id": "run-merged-1", "repo_name": "app", "status": "PR_MERGED"}
    RUNS_STORE["run-closed-1"] = {"run_id": "run-closed-1", "repo_name": "app", "status": "PR_CLOSED"}

    res_m = client.post("/scan/stop/run-merged-1")
    assert res_m.status_code == 200
    assert res_m.json()["status"] == "PR_MERGED"
    assert RUNS_STORE["run-merged-1"]["status"] == "PR_MERGED"

    res_c = client.post("/api/scan/run-closed-1/stop")
    assert res_c.status_code == 200
    assert res_c.json()["status"] == "PR_CLOSED"
    assert RUNS_STORE["run-closed-1"]["status"] == "PR_CLOSED"


def test_rerun_pipeline_endpoint():
    RUNS_STORE["run-failed-1"] = {
        "run_id": "run-failed-1",
        "repo_name": "gasan",
        "repo_url": "https://github.com/my-org/gasan.git",
        "target_branch": "master",
        "status": "FAILED",
    }
    RUNS_STORE["run-active-1"] = {
        "run_id": "run-active-1",
        "repo_name": "gasan",
        "repo_url": "https://github.com/my-org/gasan.git",
        "target_branch": "master",
        "status": "RUNNING",
    }

    with patch("src.api.main.execute_agent_pipeline", new_callable=AsyncMock), \
         patch("src.api.main.persist_run", new_callable=AsyncMock):
        res = client.post("/api/scan/run-failed-1/rerun")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "QUEUED"
        assert data["repo_name"] == "gasan"
        assert data["reran_from"] == "run-failed-1"
        assert data["run_id"] != "run-failed-1"
        assert RUNS_STORE[data["run_id"]]["target_branch"] == "master"

        res_active = client.post("/api/scan/run-active-1/rerun")
        assert res_active.status_code == 400

        res_missing = client.post("/api/scan/run-does-not-exist/rerun")
        assert res_missing.status_code == 404


