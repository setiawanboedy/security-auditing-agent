import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from src.db.pipeline_db import (
    init_pipeline_db,
    save_pipeline_run,
    load_pipeline_runs,
    _serialize_json
)
from src.api.store import RUNS_STORE, persist_run, sync_all_from_db


def test_serialize_json():
    assert _serialize_json({"a": 1}) == '{"a": 1}'
    assert _serialize_json([1, 2]) == '[1, 2]'
    assert _serialize_json("raw_string") == "raw_string"
    assert _serialize_json(None) == "{}"


@pytest.mark.asyncio
async def test_init_pipeline_db_executes_schema():
    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__.return_value = mock_conn

    with patch("src.db.pipeline_db.get_db_pool", return_value=mock_pool):
        await init_pipeline_db()
        assert mock_conn.execute.called
        call_arg = mock_conn.execute.call_args[0][0]
        assert "CREATE TABLE IF NOT EXISTS pipeline_runs" in call_arg


@pytest.mark.asyncio
async def test_save_pipeline_run_upserts():
    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__.return_value = mock_conn

    sample_run = {
        "run_id": "run-persist-1",
        "repo_name": "test-repo",
        "repo_url": "https://github.com/test/repo.git",
        "target_branch": "main",
        "status": "COMPLETED",
        "stage": "pr_delivery",
        "steps": [{"id": "step1", "status": "completed"}],
        "state": {"foo": "bar"},
        "detected_vulns": [{"vuln_id": "CVE-1"}],
        "is_verified": True,
        "pr_url": "https://github.com/test/repo/pull/1",
        "error": None
    }

    with patch("src.db.pipeline_db.get_db_pool", return_value=mock_pool):
        await save_pipeline_run(sample_run)
        assert mock_conn.execute.called
        args = mock_conn.execute.call_args[0]
        assert "INSERT INTO pipeline_runs" in args[0]
        assert args[1] == "run-persist-1"
        assert args[2] == "test-repo"
        assert args[10] is True  # is_verified


@pytest.mark.asyncio
async def test_load_pipeline_runs_returns_formatted_list():
    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__.return_value = mock_conn

    mock_row = {
        "run_id": "run-db-1",
        "repo_name": "repo1",
        "repo_url": "https://github.com/test/repo1.git",
        "target_branch": "main",
        "status": "COMPLETED",
        "stage": "done",
        "steps": '[{"id": "step1", "status": "completed"}]',
        "state": '{"state_key": "val"}',
        "detected_vulns": '[]',
        "is_verified": True,
        "pr_url": "https://github.com/test/repo1/pull/5",
        "error": None,
        "created_at": None,
        "updated_at": None
    }
    mock_conn.fetch.return_value = [mock_row]

    with patch("src.db.pipeline_db.get_db_pool", return_value=mock_pool):
        runs = await load_pipeline_runs()
        assert len(runs) == 1
        assert runs[0]["run_id"] == "run-db-1"
        assert isinstance(runs[0]["steps"], list)
        assert runs[0]["steps"][0]["id"] == "step1"
        assert runs[0]["state"]["state_key"] == "val"


@pytest.mark.asyncio
async def test_sync_all_from_db_populates_runs_store():
    mock_runs = [
        {
            "run_id": "run-sync-100",
            "repo_name": "synced-repo",
            "status": "COMPLETED",
            "steps": []
        }
    ]
    with patch("src.db.pipeline_db.load_pipeline_runs", return_value=mock_runs):
        await sync_all_from_db()
        assert "run-sync-100" in RUNS_STORE
        assert RUNS_STORE["run-sync-100"]["repo_name"] == "synced-repo"


@pytest.mark.asyncio
async def test_pipeline_run_repository_class():
    from src.db.repository import PipelineRunRepository
    repo = PipelineRunRepository()
    mock_save = AsyncMock()
    mock_load = AsyncMock(return_value=[{"run_id": "test-repo-class"}])

    with patch("src.db.pipeline_db.save_pipeline_run", mock_save), \
         patch("src.db.pipeline_db.load_pipeline_runs", mock_load):
        await repo.save_run({"run_id": "test-repo-class"})
        mock_save.assert_awaited_once_with({"run_id": "test-repo-class"})

        runs = await repo.load_runs(limit=10)
        assert len(runs) == 1
        assert runs[0]["run_id"] == "test-repo-class"
        mock_load.assert_awaited_once_with(limit=10)


