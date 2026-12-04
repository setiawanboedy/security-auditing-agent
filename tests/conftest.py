import os
import sys
from pathlib import Path
import pytest

# Add agent-core directory to sys.path so `src` is directly importable
agent_core_dir = Path(__file__).resolve().parent.parent / "agent-core"
if str(agent_core_dir) not in sys.path:
    sys.path.insert(0, str(agent_core_dir))

# Isolate unit tests from developer-local .env auth/terminal overrides
os.environ.setdefault("ENABLE_WEB_TERMINAL", "true")


@pytest.fixture(autouse=True)
def isolate_auth_settings_from_local_env(monkeypatch):
    """Ensure local .env production tokens and unreachable Docker DB do not break hermetic unit tests."""
    from src.config import settings
    from src.db import pipeline_db

    monkeypatch.setattr(settings, "dashboard_auth_token", None)
    monkeypatch.setattr(settings, "n8n_callback_secret", None)
    monkeypatch.setattr(settings, "telegram_webhook_secret", None)
    monkeypatch.setattr(settings, "enable_web_terminal", True)
    monkeypatch.setattr(settings, "public_showcase_mode", False)
    monkeypatch.setattr(settings, "github_token", None)
    monkeypatch.delenv("DASHBOARD_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("N8N_CALLBACK_SECRET", raising=False)
    monkeypatch.delenv("TELEGRAM_WEBHOOK_SECRET", raising=False)
    monkeypatch.delenv("ENABLE_WEB_TERMINAL", raising=False)
    monkeypatch.delenv("PUBLIC_SHOWCASE_MODE", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)

    async def _no_live_db(*args, **kwargs):
        raise OSError("PostgreSQL disabled in hermetic unit tests")

    monkeypatch.setattr(pipeline_db, "_DB_POOL", None)
    monkeypatch.setattr(pipeline_db.asyncpg, "create_pool", _no_live_db)


