import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from .pipeline_db import get_db_pool

logger = logging.getLogger(__name__)

_MEMORY_SCHEDULER_CONFIG: Dict[str, Any] = {
    "enabled": True,
    "cron_expr": "0 2 * * *",
    "timezone": "Asia/Makassar",
    "last_run_at": None,
    "last_run_status": None,
    "updated_at": None,
}


async def init_schedule_table():
    """Create scheduled_repositories and scheduler_config tables if they do not exist."""
    pool = await get_db_pool()
    if not pool:
        logger.warning("PostgreSQL not available. Operating with in-memory schedule store.")
        return

    schema_sql = """
    CREATE TABLE IF NOT EXISTS scheduled_repositories (
        repo_name VARCHAR(255) PRIMARY KEY,
        repo_url TEXT NOT NULL,
        default_branch VARCHAR(128) NOT NULL DEFAULT 'main',
        is_active BOOLEAN DEFAULT TRUE,
        last_scanned_at TIMESTAMP WITH TIME ZONE,
        last_status VARCHAR(64),
        created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_scheduled_repos_active ON scheduled_repositories(is_active);

    CREATE TABLE IF NOT EXISTS scheduler_config (
        id VARCHAR(32) PRIMARY KEY,
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        cron_expr VARCHAR(64) NOT NULL DEFAULT '0 2 * * *',
        timezone VARCHAR(64) NOT NULL DEFAULT 'Asia/Makassar',
        last_run_at TIMESTAMP WITH TIME ZONE,
        last_run_status VARCHAR(64),
        updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
    );
    """
    try:
        async with pool.acquire() as conn:
            await conn.execute(schema_sql)
        logger.info("Initialized PostgreSQL tables 'scheduled_repositories' and 'scheduler_config' successfully.")
    except Exception as e:
        logger.warning(f"Failed to initialize schedule tables: {e}")


async def get_scheduled_repositories() -> List[Dict[str, Any]]:
    """Retrieve all configured scheduled repositories from PostgreSQL."""
    pool = await get_db_pool()
    if not pool:
        return []

    query = """
    SELECT repo_name, repo_url, default_branch, is_active, last_scanned_at, last_status, created_at, updated_at
    FROM scheduled_repositories
    ORDER BY created_at DESC;
    """
    try:
        async with pool.acquire() as conn:
            rows = await conn.fetch(query)
            return [
                {
                    "repo_name": r["repo_name"],
                    "repo_url": r["repo_url"],
                    "default_branch": r["default_branch"],
                    "is_active": r["is_active"],
                    "last_scanned_at": r["last_scanned_at"].isoformat() if r["last_scanned_at"] else None,
                    "last_status": r["last_status"],
                    "created_at": r["created_at"].isoformat() if r["created_at"] else None,
                    "updated_at": r["updated_at"].isoformat() if r["updated_at"] else None,
                }
                for r in rows
            ]
    except Exception as e:
        logger.warning(f"Failed to load scheduled repositories from DB: {e}")
        return []


async def get_active_scheduled_repositories() -> List[Dict[str, Any]]:
    """Retrieve only active scheduled repositories."""
    pool = await get_db_pool()
    if not pool:
        return []

    query = """
    SELECT repo_name, repo_url, default_branch, is_active, last_scanned_at, last_status
    FROM scheduled_repositories
    WHERE is_active = TRUE
    ORDER BY repo_name ASC;
    """
    try:
        async with pool.acquire() as conn:
            rows = await conn.fetch(query)
            return [
                {
                    "repo_name": r["repo_name"],
                    "repo_url": r["repo_url"],
                    "default_branch": r["default_branch"],
                    "is_active": r["is_active"],
                    "last_scanned_at": r["last_scanned_at"].isoformat() if r["last_scanned_at"] else None,
                    "last_status": r["last_status"]
                }
                for r in rows
            ]
    except Exception as e:
        logger.warning(f"Failed to load active scheduled repositories from DB: {e}")
        return []


async def save_scheduled_repositories(repos: List[Dict[str, Any]]) -> bool:
    """Upsert list of repositories and their active scheduled states."""
    pool = await get_db_pool()
    if not pool:
        return False

    if not repos:
        try:
            async with pool.acquire() as conn:
                await conn.execute(
                    "UPDATE scheduled_repositories SET is_active = FALSE, updated_at = NOW();"
                )
            logger.info("Deactivated all scheduled repositories in PostgreSQL.")
            return True
        except Exception as e:
            logger.warning(f"Failed to deactivate scheduled repositories in DB: {e}")
            return False

    upsert_query = """
    INSERT INTO scheduled_repositories (repo_name, repo_url, default_branch, is_active, updated_at)
    VALUES ($1, $2, $3, $4, NOW())
    ON CONFLICT (repo_name) DO UPDATE SET
        repo_url = EXCLUDED.repo_url,
        default_branch = EXCLUDED.default_branch,
        is_active = EXCLUDED.is_active,
        updated_at = NOW();
    """
    try:
        async with pool.acquire() as conn:
            async with conn.transaction():
                for r in repos:
                    repo_name = r.get("repo_name")
                    repo_url = r.get("repo_url")
                    branch = r.get("default_branch") or "main"
                    is_active = bool(r.get("is_active", True))
                    if repo_name and repo_url:
                        await conn.execute(upsert_query, repo_name, repo_url, branch, is_active)
        logger.info(f"Persisted {len(repos)} scheduled repositories to PostgreSQL.")
        return True
    except Exception as e:
        logger.warning(f"Failed to save scheduled repositories to DB: {e}")
        return False


async def update_repo_last_scan(repo_name: str, status: str) -> bool:
    """Update last scan execution time and outcome status for a repository."""
    pool = await get_db_pool()
    if not pool:
        return False

    query = """
    UPDATE scheduled_repositories
    SET last_scanned_at = NOW(), last_status = $2, updated_at = NOW()
    WHERE repo_name = $1;
    """
    try:
        async with pool.acquire() as conn:
            await conn.execute(query, repo_name, status)
        return True
    except Exception as e:
        logger.warning(f"Failed to update last scan for repo {repo_name}: {e}")
        return False


async def get_scheduler_config() -> Dict[str, Any]:
    """Retrieve built-in cron scheduler configuration from PostgreSQL (or in-memory fallback)."""
    pool = await get_db_pool()
    if not pool:
        return dict(_MEMORY_SCHEDULER_CONFIG)

    query = """
    SELECT enabled, cron_expr, timezone, last_run_at, last_run_status, updated_at
    FROM scheduler_config
    WHERE id = 'default'
    LIMIT 1;
    """
    try:
        async with pool.acquire() as conn:
            row = await conn.fetchrow(query)
        if not row:
            return dict(_MEMORY_SCHEDULER_CONFIG)
        cfg = {
            "enabled": bool(row["enabled"]),
            "cron_expr": row["cron_expr"],
            "timezone": row["timezone"],
            "last_run_at": row["last_run_at"].isoformat() if row["last_run_at"] else None,
            "last_run_status": row["last_run_status"],
            "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
        }
        _MEMORY_SCHEDULER_CONFIG.update(cfg)
        return cfg
    except Exception as e:
        logger.warning(f"Failed to load scheduler_config from DB: {e}")
        return dict(_MEMORY_SCHEDULER_CONFIG)


async def save_scheduler_config(enabled: bool, cron_expr: str, tz_name: str) -> Dict[str, Any]:
    """Persist built-in cron scheduler configuration to PostgreSQL (and in-memory fallback)."""
    now_iso = datetime.now(timezone.utc).isoformat()
    _MEMORY_SCHEDULER_CONFIG.update({
        "enabled": bool(enabled),
        "cron_expr": cron_expr,
        "timezone": tz_name,
        "updated_at": now_iso,
    })

    pool = await get_db_pool()
    if not pool:
        return dict(_MEMORY_SCHEDULER_CONFIG)

    upsert_sql = """
    INSERT INTO scheduler_config (id, enabled, cron_expr, timezone, updated_at)
    VALUES ('default', $1, $2, $3, NOW())
    ON CONFLICT (id) DO UPDATE SET
        enabled = EXCLUDED.enabled,
        cron_expr = EXCLUDED.cron_expr,
        timezone = EXCLUDED.timezone,
        updated_at = NOW()
    RETURNING enabled, cron_expr, timezone, last_run_at, last_run_status, updated_at;
    """
    try:
        async with pool.acquire() as conn:
            row = await conn.fetchrow(upsert_sql, bool(enabled), cron_expr, tz_name)
        if row:
            cfg = {
                "enabled": bool(row["enabled"]),
                "cron_expr": row["cron_expr"],
                "timezone": row["timezone"],
                "last_run_at": row["last_run_at"].isoformat() if row["last_run_at"] else None,
                "last_run_status": row["last_run_status"],
                "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
            }
            _MEMORY_SCHEDULER_CONFIG.update(cfg)
            return cfg
    except Exception as e:
        logger.warning(f"Failed to save scheduler_config to DB: {e}")
    return dict(_MEMORY_SCHEDULER_CONFIG)


async def update_scheduler_last_run(status: str) -> None:
    """Update last execution timestamp and status for the built-in cron scheduler."""
    _MEMORY_SCHEDULER_CONFIG["last_run_at"] = datetime.now(timezone.utc).isoformat()
    _MEMORY_SCHEDULER_CONFIG["last_run_status"] = status

    pool = await get_db_pool()
    if not pool:
        return

    upsert_sql = """
    INSERT INTO scheduler_config (id, enabled, cron_expr, timezone, last_run_at, last_run_status, updated_at)
    VALUES ('default', $1, $2, $3, NOW(), $4, NOW())
    ON CONFLICT (id) DO UPDATE SET
        last_run_at = NOW(),
        last_run_status = EXCLUDED.last_run_status,
        updated_at = NOW();
    """
    try:
        async with pool.acquire() as conn:
            await conn.execute(
                upsert_sql,
                bool(_MEMORY_SCHEDULER_CONFIG.get("enabled", True)),
                _MEMORY_SCHEDULER_CONFIG.get("cron_expr", "0 2 * * *"),
                _MEMORY_SCHEDULER_CONFIG.get("timezone", "Asia/Makassar"),
                status,
            )
    except Exception as e:
        logger.warning(f"Failed to update scheduler_config last_run: {e}")

