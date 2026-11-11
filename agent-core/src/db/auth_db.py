import json
import logging
from typing import Dict, Any, List, Optional
from pathlib import Path

from .pipeline_db import get_db_pool
from ..config import settings

logger = logging.getLogger(__name__)


async def init_auth_table():
    """Create auth_sessions table if it does not exist."""
    pool = await get_db_pool()
    if not pool:
        logger.warning("PostgreSQL pool not available. Cannot initialize auth_sessions table.")
        return

    schema_sql = """
    CREATE TABLE IF NOT EXISTS auth_sessions (
        provider VARCHAR(50) PRIMARY KEY,
        token TEXT NOT NULL,
        auth_type VARCHAR(50) NOT NULL DEFAULT 'oauth',
        account_info JSONB DEFAULT '{}'::jsonb,
        updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
    );
    """
    try:
        async with pool.acquire() as conn:
            await conn.execute(schema_sql)
            logger.info("Initialized auth_sessions database table successfully.")
    except Exception as e:
        logger.warning(f"Failed to initialize auth_sessions table: {e}")


async def save_auth_session(
    provider: str,
    token: str,
    auth_type: str = "oauth",
    account_info: Optional[Dict[str, Any]] = None
):
    """Insert or update an authentication session in PostgreSQL."""
    pool = await get_db_pool()
    if not pool:
        return

    info_json = json.dumps(account_info or {})
    upsert_sql = """
    INSERT INTO auth_sessions (provider, token, auth_type, account_info, updated_at)
    VALUES ($1, $2, $3, $4::jsonb, NOW())
    ON CONFLICT (provider) DO UPDATE SET
        token = EXCLUDED.token,
        auth_type = EXCLUDED.auth_type,
        account_info = EXCLUDED.account_info,
        updated_at = NOW();
    """
    try:
        async with pool.acquire() as conn:
            await conn.execute(upsert_sql, provider, token, auth_type, info_json)
            logger.info(f"Persisted '{provider}' authentication session to PostgreSQL.")
    except Exception as e:
        logger.warning(f"Failed to persist '{provider}' auth session to PostgreSQL: {e}")


async def get_auth_session(provider: str) -> Optional[Dict[str, Any]]:
    """Retrieve an active authentication session from PostgreSQL by provider name."""
    pool = await get_db_pool()
    if not pool:
        return None

    query = """
    SELECT provider, token, auth_type, account_info, updated_at
    FROM auth_sessions
    WHERE provider = $1;
    """
    try:
        async with pool.acquire() as conn:
            row = await conn.fetchrow(query, provider)
            if not row:
                return None
            info = json.loads(row["account_info"]) if isinstance(row["account_info"], str) else (row["account_info"] or {})
            return {
                "provider": row["provider"],
                "token": row["token"],
                "auth_type": row["auth_type"],
                "account_info": info,
                "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None
            }
    except Exception as e:
        logger.warning(f"Failed to load '{provider}' auth session from PostgreSQL: {e}")
        return None


async def delete_auth_session(provider: str):
    """Remove an authentication session from PostgreSQL."""
    pool = await get_db_pool()
    if not pool:
        return

    query = "DELETE FROM auth_sessions WHERE provider = $1;"
    try:
        async with pool.acquire() as conn:
            await conn.execute(query, provider)
            logger.info(f"Removed '{provider}' authentication session from PostgreSQL.")
    except Exception as e:
        logger.warning(f"Failed to delete '{provider}' auth session from PostgreSQL: {e}")


async def load_all_auth_sessions() -> List[Dict[str, Any]]:
    """Retrieve all stored authentication sessions."""
    pool = await get_db_pool()
    if not pool:
        return []

    query = "SELECT provider, token, auth_type, account_info, updated_at FROM auth_sessions;"
    sessions: List[Dict[str, Any]] = []
    try:
        async with pool.acquire() as conn:
            rows = await conn.fetch(query)
            for r in rows:
                info = json.loads(r["account_info"]) if isinstance(r["account_info"], str) else (r["account_info"] or {})
                sessions.append({
                    "provider": r["provider"],
                    "token": r["token"],
                    "auth_type": r["auth_type"],
                    "account_info": info,
                    "updated_at": r["updated_at"].isoformat() if r["updated_at"] else None
                })
    except Exception as e:
        logger.warning(f"Failed to load all auth sessions from PostgreSQL: {e}")
    return sessions


async def restore_auth_sessions_to_runtime():
    """Restore persisted sessions into environment variables, settings, and file markers upon boot."""
    sessions = await load_all_auth_sessions()
    if not sessions:
        return

    import os
    for s in sessions:
        provider = s["provider"]
        token = s["token"]
        info = s.get("account_info", {})

        if provider == "github" and token:
            settings.github_token = token
            os.environ["GITHUB_TOKEN"] = token
            try:
                from ..api.github_routes import _save_persistent_token
                _save_persistent_token(token, method=s.get("auth_type", "oauth"))
            except Exception:
                pass
            logger.info("Restored GitHub authentication session from PostgreSQL.")

        elif provider == "gemini" and token:
            os.environ["GEMINI_API_KEY"] = token
            logger.info("Restored GEMINI_API_KEY authentication session from PostgreSQL.")

        elif provider == "agy_oauth":
            # Restore marker to filesystem in known gemini dirs
            import time
            from ..api.dashboard import _get_gemini_dirs, _AGY_PROBE_CACHE
            for gdir in _get_gemini_dirs():
                try:
                    marker = gdir / "antigravity-oauth-token"
                    marker.parent.mkdir(parents=True, exist_ok=True)
                    marker.write_text(json.dumps({
                        "authenticated": True,
                        "timestamp": time.time(),
                        "method": "google_oauth"
                    }), encoding="utf-8")
                except Exception as me:
                    logger.warning(f"Could not restore AGY token marker to {gdir}: {me}")
            _AGY_PROBE_CACHE["connected"] = True
            _AGY_PROBE_CACHE["last_checked"] = time.time()
            logger.info("Restored AGY OAuth authentication session from PostgreSQL.")

