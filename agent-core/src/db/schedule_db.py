import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from .pipeline_db import get_db_pool

logger = logging.getLogger(__name__)


async def init_schedule_table():
    """Create scheduled_repositories table if it does not exist."""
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
    """
    try:
        async with pool.acquire() as conn:
            await conn.execute(schema_sql)
        logger.info("Initialized PostgreSQL table 'scheduled_repositories' successfully.")
    except Exception as e:
        logger.warning(f"Failed to initialize scheduled_repositories table: {e}")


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

