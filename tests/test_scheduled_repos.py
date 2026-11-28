import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from starlette.testclient import TestClient

from src.api.main import app, RUNS_STORE
from src.db.schedule_db import (
    init_schedule_table,
    get_scheduled_repositories,
    get_active_scheduled_repositories,
    save_scheduled_repositories,
    update_repo_last_scan
)

client = TestClient(app)


@pytest.fixture
def mock_pool():
    mock_conn = AsyncMock()
    mock_conn.execute = AsyncMock(return_value="OK")
    mock_conn.fetch = AsyncMock(return_value=[
        {
            "repo_name": "sample-vulnerable-nextjs",
            "repo_url": "https://github.com/my-org/sample-vulnerable-nextjs.git",
            "default_branch": "main",
            "is_active": True,
            "last_scanned_at": None,
            "last_status": "COMPLETED",
            "created_at": None,
            "updated_at": None
        },
        {
            "repo_name": "gasan",
            "repo_url": "https://github.com/my-org/gasan.git",
            "default_branch": "master",
            "is_active": False,
            "last_scanned_at": None,
            "last_status": None,
            "created_at": None,
            "updated_at": None
        }
    ])

    mock_p = MagicMock()
    mock_p.acquire.return_value.__aenter__.return_value = mock_conn
    mock_p.acquire.return_value.__aexit__.return_value = None
    mock_conn.transaction = MagicMock()
    mock_conn.transaction.return_value.__aenter__ = AsyncMock(return_value=None)
    mock_conn.transaction.return_value.__aexit__ = AsyncMock(return_value=None)
    return mock_p, mock_conn


@pytest.mark.asyncio
async def test_init_schedule_table(mock_pool):
    pool, conn = mock_pool
    with patch("src.db.schedule_db.get_db_pool", AsyncMock(return_value=pool)):
        await init_schedule_table()
        conn.execute.assert_called_once()
        assert "scheduled_repositories" in conn.execute.call_args[0][0]


@pytest.mark.asyncio
async def test_get_scheduled_repositories(mock_pool):
    pool, conn = mock_pool
    with patch("src.db.schedule_db.get_db_pool", AsyncMock(return_value=pool)):
        repos = await get_scheduled_repositories()
        assert len(repos) == 2
        assert repos[0]["repo_name"] == "sample-vulnerable-nextjs"
        assert repos[0]["is_active"] is True
        assert repos[1]["repo_name"] == "gasan"
        assert repos[1]["is_active"] is False


@pytest.mark.asyncio
async def test_save_scheduled_repositories(mock_pool):
    pool, conn = mock_pool
    with patch("src.db.schedule_db.get_db_pool", AsyncMock(return_value=pool)):
        payload = [
            {"repo_name": "repo-a", "repo_url": "https://github.com/test/repo-a.git", "is_active": True},
            {"repo_name": "repo-b", "repo_url": "https://github.com/test/repo-b.git", "is_active": False}
        ]
        ok = await save_scheduled_repositories(payload)
        assert ok is True
        assert conn.execute.call_count == 2


@pytest.mark.asyncio
async def test_update_repo_last_scan(mock_pool):
    pool, conn = mock_pool
    with patch("src.db.schedule_db.get_db_pool", AsyncMock(return_value=pool)):
        ok = await update_repo_last_scan("sample-vulnerable-nextjs", "COMPLETED")
        assert ok is True
        conn.execute.assert_called_once()
        assert "sample-vulnerable-nextjs" in conn.execute.call_args[0]


def test_api_schedule_repos_endpoint():
    mock_gh_repos = [
        {
            "name": "sample-vulnerable-nextjs",
            "full_name": "my-org/sample-vulnerable-nextjs",
            "clone_url": "https://github.com/my-org/sample-vulnerable-nextjs.git",
            "default_branch": "main",
            "private": True,
            "language": "TypeScript"
        }
    ]
    mock_db_repos = [
        {
            "repo_name": "sample-vulnerable-nextjs",
            "repo_url": "https://github.com/my-org/sample-vulnerable-nextjs.git",
            "default_branch": "main",
            "is_active": True,
            "last_scanned_at": None,
            "last_status": "COMPLETED"
        }
    ]

    with patch("src.api.github_routes.list_github_repositories", AsyncMock(return_value=mock_gh_repos)), \
         patch("src.api.main.get_scheduled_repositories", AsyncMock(return_value=mock_db_repos)):
        resp = client.get("/api/schedule/repos")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 1
        assert data["active_scheduled_count"] == 1
        assert data["repositories"][0]["repo_name"] == "sample-vulnerable-nextjs"
        assert data["repositories"][0]["is_scheduled"] is True


def test_api_save_schedule_repos_endpoint():
    payload = {
        "repositories": [
            {
                "repo_name": "sample-vulnerable-nextjs",
                "repo_url": "https://github.com/my-org/sample-vulnerable-nextjs.git",
                "default_branch": "main",
                "is_active": True
            }
        ]
    }
    with patch("src.api.main.save_scheduled_repositories", AsyncMock(return_value=True)):
        resp = client.post("/api/schedule/repos", json=payload)
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "success"
        assert data["count"] == 1


def test_api_dispatch_scheduled_scans_endpoint():
    mock_active = [
        {
            "repo_name": "repo-scheduled-1",
            "repo_url": "https://github.com/test/repo-scheduled-1.git",
            "default_branch": "main",
            "is_active": True
        }
    ]
    mock_dispatch_res = {
        "run_id": "run-sched123",
        "status": "QUEUED",
        "repo_name": "repo-scheduled-1",
        "message": "Scan job run-sched123 queued for execution."
    }

    with patch("src.api.main.get_active_scheduled_repositories", AsyncMock(return_value=mock_active)), \
         patch("src.api.main.dispatch_single_scan", AsyncMock(return_value=mock_dispatch_res)), \
         patch("src.api.main.update_repo_last_scan", AsyncMock(return_value=True)):
        resp = client.post("/scan/scheduled/dispatch")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "dispatched"
        assert data["dispatched_count"] == 1
        assert len(data["runs"]) == 1
        assert data["runs"][0]["run_id"] == "run-sched123"


def test_api_dispatch_batch_endpoint():
    payload = {
        "repositories": [
            "https://github.com/test/repo-1.git",
            "https://github.com/test/repo-2.git"
        ],
        "target_branch": "main"
    }
    mock_dispatch_res = {
        "run_id": "run-batch123",
        "status": "QUEUED",
        "repo_name": "repo-1",
        "message": "Queued"
    }

    with patch("src.api.main.dispatch_single_scan", AsyncMock(return_value=mock_dispatch_res)):
        resp = client.post("/scan/batch", json=payload)
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "dispatched"
        assert data["dispatched_count"] == 2


@pytest.mark.asyncio
async def test_save_scheduled_repositories_empty_list_deactivates_all(mock_pool):
    pool, conn = mock_pool
    with patch("src.db.schedule_db.get_db_pool", AsyncMock(return_value=pool)):
        ok = await save_scheduled_repositories([])
        assert ok is True
        conn.execute.assert_called_once()
        assert "is_active = FALSE" in conn.execute.call_args[0][0]

