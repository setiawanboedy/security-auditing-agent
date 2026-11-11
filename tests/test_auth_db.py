import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from src.db.auth_db import (
    init_auth_table,
    save_auth_session,
    get_auth_session,
    delete_auth_session,
    load_all_auth_sessions,
    restore_auth_sessions_to_runtime
)
from src.db.repository import AuthSessionRepository
from src.config import settings


@pytest.mark.asyncio
async def test_init_auth_table_executes_ddl():
    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__.return_value = mock_conn

    with patch("src.db.auth_db.get_db_pool", return_value=mock_pool):
        await init_auth_table()
        assert mock_conn.execute.called
        call_sql = mock_conn.execute.call_args[0][0]
        assert "CREATE TABLE IF NOT EXISTS auth_sessions" in call_sql


@pytest.mark.asyncio
async def test_save_auth_session_upserts():
    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__.return_value = mock_conn

    with patch("src.db.auth_db.get_db_pool", return_value=mock_pool):
        await save_auth_session("github", "ghp_mock_token_123", auth_type="oauth", account_info={"login": "testuser"})
        assert mock_conn.execute.called
        args = mock_conn.execute.call_args[0]
        assert "INSERT INTO auth_sessions" in args[0]
        assert args[1] == "github"
        assert args[2] == "ghp_mock_token_123"
        assert args[3] == "oauth"
        assert "testuser" in args[4]


@pytest.mark.asyncio
async def test_get_auth_session_returns_record():
    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__.return_value = mock_conn

    mock_row = {
        "provider": "github",
        "token": "ghp_existing_token",
        "auth_type": "oauth",
        "account_info": '{"login": "existing_user"}',
        "updated_at": None
    }
    mock_conn.fetchrow.return_value = mock_row

    with patch("src.db.auth_db.get_db_pool", return_value=mock_pool):
        session = await get_auth_session("github")
        assert session is not None
        assert session["provider"] == "github"
        assert session["token"] == "ghp_existing_token"
        assert session["account_info"]["login"] == "existing_user"


@pytest.mark.asyncio
async def test_delete_auth_session_executes_delete():
    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__.return_value = mock_conn

    with patch("src.db.auth_db.get_db_pool", return_value=mock_pool):
        await delete_auth_session("github")
        assert mock_conn.execute.called
        args = mock_conn.execute.call_args[0]
        assert "DELETE FROM auth_sessions WHERE provider = $1" in args[0]
        assert args[1] == "github"


@pytest.mark.asyncio
async def test_restore_auth_sessions_to_runtime():
    mock_sessions = [
        {
            "provider": "github",
            "token": "ghp_restored_from_db_999",
            "auth_type": "oauth",
            "account_info": {"login": "restored_user"}
        },
        {
            "provider": "gemini",
            "token": "AIzaSy_restored_key_123",
            "auth_type": "api_key",
            "account_info": {}
        }
    ]

    import os
    with patch("src.db.auth_db.load_all_auth_sessions", return_value=mock_sessions):
        await restore_auth_sessions_to_runtime()
        assert settings.github_token == "ghp_restored_from_db_999"
        assert os.environ.get("GITHUB_TOKEN") == "ghp_restored_from_db_999"
        assert os.environ.get("GEMINI_API_KEY") == "AIzaSy_restored_key_123"


@pytest.mark.asyncio
async def test_auth_session_repository_class():
    repo = AuthSessionRepository()
    mock_save = AsyncMock()
    mock_get = AsyncMock(return_value={"provider": "github", "token": "abc"})
    mock_delete = AsyncMock()

    with patch("src.db.auth_db.save_auth_session", mock_save), \
         patch("src.db.auth_db.get_auth_session", mock_get), \
         patch("src.db.auth_db.delete_auth_session", mock_delete):
        await repo.save_session("github", "abc")
        mock_save.assert_awaited_once_with("github", "abc", "oauth", None)

        sess = await repo.get_session("github")
        assert sess["provider"] == "github"

        await repo.delete_session("github")
        mock_delete.assert_awaited_once_with("github")

