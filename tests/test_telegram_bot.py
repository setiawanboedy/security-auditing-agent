import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch
from src.api.telegram_bot import TelegramBotService
from src.api.store import RUNS_STORE


@pytest.fixture
def mock_runs_store():
    RUNS_STORE.clear()
    RUNS_STORE["run-test1234"] = {
        "run_id": "run-test1234",
        "repo_name": "sample-vulnerable-repo",
        "status": "COMPLETED",
        "is_verified": True,
        "state": {
            "run_id": "run-test1234",
            "repo_name": "sample-vulnerable-repo",
            "repo_url": "https://github.com/my-org/sample-vulnerable-repo.git",
            "work_dir": "/tmp/test",
            "is_verified": True,
            "active_vuln": {
                "vuln_id": "CVE-2024-TEST",
                "severity": "CRITICAL",
                "target_file": "package.json",
                "description": "Test vulnerability"
            }
        }
    }
    yield RUNS_STORE
    RUNS_STORE.clear()


def test_telegram_bot_is_configured():
    with patch.dict("os.environ", {"TELEGRAM_BOT_TOKEN": "123:ABC", "TELEGRAM_CHAT_ID": "844224286"}):
        bot = TelegramBotService()
        assert bot.is_configured() is True
        assert bot.bot_token == "123:ABC"
        assert bot.default_chat_id == "844224286"

    with patch.dict("os.environ", {"TELEGRAM_BOT_TOKEN": ""}):
        bot = TelegramBotService()
        assert bot.is_configured() is False


def test_resolve_run_id_direct_colon(mock_runs_store):
    bot = TelegramBotService()
    # Pattern: APPROVE:<run_id>
    assert bot._resolve_run_id("APPROVE:run-test1234") == "run-test1234"
    # Pattern: APPROVE:<run_id>:<vuln_id>
    assert bot._resolve_run_id("APPROVE:run-test1234:CVE-2024-TEST") == "run-test1234"
    # Pattern: REJECT:<run_id>
    assert bot._resolve_run_id("REJECT:run-test1234") == "run-test1234"


def test_resolve_run_id_vuln_suffix(mock_runs_store):
    bot = TelegramBotService()
    # Pattern: APPROVE_<vuln_id>
    assert bot._resolve_run_id("APPROVE_CVE-2024-TEST") == "run-test1234"


def test_resolve_run_id_test_run():
    bot = TelegramBotService()
    assert bot._resolve_run_id("APPROVE:test-run-1:CVE-TEST") == "test-run"


@pytest.mark.asyncio
async def test_process_callback_query_approve(mock_runs_store):
    mock_nodes = MagicMock()
    mock_nodes.pr_delivery_node = AsyncMock(return_value={"pr_url": "https://github.com/my-org/sample-vulnerable-repo/pull/99"})

    bot = TelegramBotService(nodes=mock_nodes)
    bot.default_chat_id = "12345"
    bot.answer_callback_query = AsyncMock(return_value=True)
    bot.send_message = AsyncMock(return_value={"ok": True})

    cb = {
        "id": "query-999",
        "data": "APPROVE:run-test1234",
        "from": {"first_name": "Alice", "username": "alice_dev", "id": 12345},
        "message": {"chat": {"id": 12345}}
    }

    await bot.process_callback_query(cb)

    # Verified immediate acknowledgment was called
    bot.answer_callback_query.assert_called_once_with("query-999", text="Approval diterima! Sedang memproses PR...")

    # Verified pr_delivery_node was called
    mock_nodes.pr_delivery_node.assert_called_once()
    assert RUNS_STORE["run-test1234"]["status"] == "PR_CREATED"
    assert RUNS_STORE["run-test1234"]["pr_url"] == "https://github.com/my-org/sample-vulnerable-repo/pull/99"

    # Verified success message sent
    assert bot.send_message.call_count >= 2
    last_msg = bot.send_message.call_args_list[-1][1]["text"]
    assert "[SUCCESS] Pull Request Berhasil Dibuat!" in last_msg
    assert "https://github.com/my-org/sample-vulnerable-repo/pull/99" in last_msg


@pytest.mark.asyncio
async def test_process_callback_query_reject(mock_runs_store):
    bot = TelegramBotService()
    bot.default_chat_id = "54321"
    bot.answer_callback_query = AsyncMock(return_value=True)
    bot.send_message = AsyncMock(return_value={"ok": True})

    cb = {
        "id": "query-888",
        "data": "REJECT:run-test1234",
        "from": {"first_name": "Bob", "username": "bob_sec", "id": 54321},
        "message": {"chat": {"id": 54321}}
    }

    await bot.process_callback_query(cb)

    bot.answer_callback_query.assert_called_once_with("query-888", text="Remediasi ditolak.")
    assert RUNS_STORE["run-test1234"]["status"] == "REJECTED"
    bot.send_message.assert_called_once()
    assert "[REJECTED]" in bot.send_message.call_args[1]["text"]


@pytest.mark.asyncio
async def test_process_callback_query_unauthorized(mock_runs_store):
    bot = TelegramBotService()
    bot.default_chat_id = "99999"
    bot.answer_callback_query = AsyncMock(return_value=True)

    cb = {
        "id": "query-unauth",
        "data": "APPROVE:run-test1234",
        "from": {"first_name": "Eve", "username": "eve", "id": 66666},
        "message": {"chat": {"id": 66666}}
    }

    await bot.process_callback_query(cb)
    bot.answer_callback_query.assert_called_once_with("query-unauth", text="Akses tidak diizinkan.")


@pytest.mark.asyncio
async def test_process_message_commands(mock_runs_store):
    bot = TelegramBotService()
    bot.default_chat_id = "12345"
    bot.send_message = AsyncMock(return_value={"ok": True})

    # Test /status
    await bot.process_message({"text": "/status", "chat": {"id": 12345}})
    bot.send_message.assert_called_once()
    assert "[STATUS] Ringkasan Pipeline Runs Terbaru:" in bot.send_message.call_args[0][1]

    bot.send_message.reset_mock()

    # Test /help
    await bot.process_message({"text": "/help", "chat": {"id": 12345}})
    bot.send_message.assert_called_once()
    assert "[AUTONOMOUS SECURITY AUDITING BOT]" in bot.send_message.call_args[0][1]


@pytest.mark.asyncio
async def test_process_callback_query_merge(mock_runs_store):
    # Setup run with existing PR
    RUNS_STORE["run-test1234"]["pr_url"] = "https://github.com/my-org/sample-vulnerable-repo/pull/42"
    RUNS_STORE["run-test1234"]["status"] = "PR_CREATED"

    bot = TelegramBotService()
    bot.default_chat_id = "54321"
    bot.answer_callback_query = AsyncMock(return_value=True)
    bot.send_message = AsyncMock(return_value={"ok": True})

    with patch("src.vcs.github.GitHubClient.merge_pull_request", new_callable=AsyncMock) as mock_merge:
        mock_merge.return_value = {"merged": True, "sha": "abcdef123456", "message": "Merged"}
        cb = {
            "id": "query-merge-1",
            "data": "MERGE:run-test1234:42",
            "from": {"first_name": "Alice", "username": "alice_lead", "id": 54321},
            "message": {"chat": {"id": 54321}}
        }
        await bot.process_callback_query(cb)

        bot.answer_callback_query.assert_called_once_with("query-merge-1", text="Persetujuan diterima! Sedang me-merge Pull Request...")
        mock_merge.assert_called_once_with(
            repo_owner="my-org",
            repo_name="sample-vulnerable-repo",
            pull_number=42,
            commit_title="fix(security): merge remediation PR #42 approved by @alice_lead",
            merge_method="squash"
        )
        assert RUNS_STORE["run-test1234"]["status"] == "PR_MERGED"
        last_msg = bot.send_message.call_args_list[-1][1]["text"]
        assert "[SUCCESS] Pull Request #42 Berhasil Di-Merge!" in last_msg
        assert "abcdef1" in last_msg


@pytest.mark.asyncio
async def test_process_callback_query_close(mock_runs_store):
    RUNS_STORE["run-test1234"]["pr_url"] = "https://github.com/my-org/sample-vulnerable-repo/pull/42"
    RUNS_STORE["run-test1234"]["status"] = "PR_CREATED"

    bot = TelegramBotService()
    bot.default_chat_id = "54321"
    bot.answer_callback_query = AsyncMock(return_value=True)
    bot.send_message = AsyncMock(return_value={"ok": True})

    with patch("src.vcs.github.GitHubClient.close_pull_request", new_callable=AsyncMock) as mock_close:
        mock_close.return_value = {"closed": True, "message": "Closed"}
        cb = {
            "id": "query-close-1",
            "data": "CLOSE:run-test1234:42",
            "from": {"first_name": "Alice", "username": "alice_lead", "id": 54321},
            "message": {"chat": {"id": 54321}}
        }
        await bot.process_callback_query(cb)

        bot.answer_callback_query.assert_called_once_with("query-close-1", text="Menutup Pull Request...")
        mock_close.assert_called_once_with(
            repo_owner="my-org",
            repo_name="sample-vulnerable-repo",
            pull_number=42
        )
        assert RUNS_STORE["run-test1234"]["status"] == "PR_CLOSED"
        last_msg = bot.send_message.call_args_list[-1][1]["text"]
        assert "[CLOSED] Pull Request #42" in last_msg


@pytest.mark.asyncio
async def test_process_callback_query_approve_with_existing_pr_merges(mock_runs_store):
    # If legacy APPROVE is clicked on a run that already has a PR, it should merge rather than duplicate delivery
    RUNS_STORE["run-test1234"]["pr_url"] = "https://github.com/my-org/sample-vulnerable-repo/pull/42"
    RUNS_STORE["run-test1234"]["status"] = "PR_CREATED"

    bot = TelegramBotService()
    bot.default_chat_id = "54321"
    bot.answer_callback_query = AsyncMock(return_value=True)
    bot.send_message = AsyncMock(return_value={"ok": True})

    with patch("src.vcs.github.GitHubClient.merge_pull_request", new_callable=AsyncMock) as mock_merge:
        mock_merge.return_value = {"merged": True, "sha": "1234567abcdef", "message": "Merged"}
        cb = {
            "id": "query-legacy-1",
            "data": "APPROVE:run-test1234",
            "from": {"first_name": "Alice", "username": "alice_lead", "id": 54321},
            "message": {"chat": {"id": 54321}}
        }
        await bot.process_callback_query(cb)

        mock_merge.assert_called_once()
        assert RUNS_STORE["run-test1234"]["status"] == "PR_MERGED"


@pytest.mark.asyncio
async def test_send_message_retries_on_transient_timeout():
    import httpx
    bot = TelegramBotService()
    bot.bot_token = "123:ABC"
    bot.api_base = "https://api.telegram.org/bot123:ABC"

    ok_resp = MagicMock()
    ok_resp.status_code = 200
    ok_resp.json.return_value = {"ok": True, "result": {"message_id": 101}}

    mock_client = MagicMock()
    mock_client.post = AsyncMock(side_effect=[httpx.ConnectTimeout(""), ok_resp])
    mock_cm = MagicMock()
    mock_cm.__aenter__ = AsyncMock(return_value=mock_client)
    mock_cm.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.telegram_bot.httpx.AsyncClient", return_value=mock_cm), \
         patch("src.api.telegram_bot.asyncio.sleep", new_callable=AsyncMock) as mock_sleep:
        res = await bot.send_message("844224286", "Test alert", max_attempts=3)

    assert res == {"ok": True, "result": {"message_id": 101}}
    assert mock_client.post.call_count == 2
    mock_sleep.assert_called_once_with(1.0)


@pytest.mark.asyncio
async def test_send_message_does_not_retry_on_client_error():
    bot = TelegramBotService()
    bot.bot_token = "123:ABC"
    bot.api_base = "https://api.telegram.org/bot123:ABC"

    bad_resp = MagicMock()
    bad_resp.status_code = 400
    bad_resp.text = '{"ok":false,"description":"Bad Request: chat not found"}'

    mock_client = MagicMock()
    mock_client.post = AsyncMock(return_value=bad_resp)
    mock_cm = MagicMock()
    mock_cm.__aenter__ = AsyncMock(return_value=mock_client)
    mock_cm.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.telegram_bot.httpx.AsyncClient", return_value=mock_cm), \
         patch("src.api.telegram_bot.asyncio.sleep", new_callable=AsyncMock) as mock_sleep:
        res = await bot.send_message("invalid-chat", "Test alert", max_attempts=3)

    assert res is None
    assert mock_client.post.call_count == 1
    mock_sleep.assert_not_called()


def test_resolve_run_id_does_not_fallback_to_unrelated_run(mock_runs_store):
    bot = TelegramBotService()
    assert bot._resolve_run_id("MERGE:run-deleted-9999:12") == "run-deleted-9999"
    assert bot._resolve_run_id("APPROVE_UNKNOWN_CVE_9999") is None


@pytest.mark.asyncio
async def test_telegram_bot_fails_closed_when_chat_id_unconfigured(mock_runs_store, monkeypatch):
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    bot = TelegramBotService()
    bot.default_chat_id = ""
    bot.answer_callback_query = AsyncMock(return_value=True)
    bot.send_message = AsyncMock(return_value={"ok": True})

    cb = {
        "id": "query-open",
        "data": "APPROVE:run-test1234",
        "from": {"first_name": "Stranger", "id": 77777},
        "message": {"chat": {"id": 77777}}
    }
    await bot.process_callback_query(cb)
    bot.answer_callback_query.assert_called_once_with("query-open", text="Akses tidak diizinkan.")

    await bot.process_message({"text": "/status", "chat": {"id": 77777}})
    bot.send_message.assert_called_once()
    assert "[ACCESS DENIED]" in bot.send_message.call_args[0][1]



