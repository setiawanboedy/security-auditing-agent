import json
import logging
import asyncpg
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from ..config import settings

logger = logging.getLogger(__name__)

_DB_POOL: Optional[asyncpg.Pool] = None


async def get_db_pool() -> Optional[asyncpg.Pool]:
    """Get or initialize asyncpg database connection pool."""
    global _DB_POOL
    if _DB_POOL is None:
        try:
            _DB_POOL = await asyncpg.create_pool(
                dsn=settings.postgres_url,
                min_size=1,
                max_size=10,
                timeout=3.0,
                command_timeout=15.0
            )
            logger.info("Connected to PostgreSQL for pipeline run persistence.")
        except Exception as e:
            logger.warning(f"Failed to connect to PostgreSQL: {type(e).__name__}: {e}")
            _DB_POOL = None
    return _DB_POOL


async def close_db_pool():
    """Close active asyncpg database connection pool."""
    global _DB_POOL
    if _DB_POOL:
        try:
            await _DB_POOL.close()
            logger.info("Closed PostgreSQL connection pool.")
        except Exception as e:
            logger.warning(f"Error closing DB pool: {e}")
        finally:
            _DB_POOL = None


async def init_pipeline_db():
    """Create pipeline_runs table and indexes if they do not exist."""
    pool = await get_db_pool()
    if not pool:
        logger.warning("PostgreSQL not available. Operating with in-memory pipeline store.")
        return

    schema_sql = """
    CREATE TABLE IF NOT EXISTS pipeline_runs (
        run_id VARCHAR(64) PRIMARY KEY,
        repo_name VARCHAR(255) NOT NULL,
        repo_url TEXT NOT NULL,
        target_branch VARCHAR(128) NOT NULL DEFAULT 'main',
        status VARCHAR(64) NOT NULL,
        stage VARCHAR(128),
        steps JSONB DEFAULT '[]'::jsonb,
        state JSONB DEFAULT '{}'::jsonb,
        detected_vulns JSONB DEFAULT '[]'::jsonb,
        is_verified BOOLEAN DEFAULT FALSE,
        pr_url TEXT,
        error TEXT,
        created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_pipeline_runs_created_at ON pipeline_runs(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_pipeline_runs_status ON pipeline_runs(status);
    """
    try:
        async with pool.acquire() as conn:
            await conn.execute(schema_sql)
            logger.info("Initialized pipeline_runs database schema successfully.")
    except Exception as e:
        logger.warning(f"Failed to initialize pipeline_runs database schema: {e}")


def _default_serializer(obj: Any) -> Any:
    if hasattr(obj, "model_dump"):
        return obj.model_dump()
    if hasattr(obj, "dict"):
        return obj.dict()
    if isinstance(obj, (set, frozenset)):
        return list(obj)
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    return str(obj)


def _serialize_json(val: Any) -> str:
    """Helper to convert dict/list/models to json string for asyncpg JSONB."""
    if val is None:
        return "{}"
    if isinstance(val, str):
        return val
    try:
        return json.dumps(val, default=_default_serializer)
    except Exception:
        return json.dumps(val or {}, default=str)


async def save_pipeline_run(run_data: Dict[str, Any]):
    """Insert or update a pipeline run record in PostgreSQL."""
    pool = await get_db_pool()
    if not pool:
        return

    run_id = run_data.get("run_id")
    if not run_id:
        return

    upsert_sql = """
    INSERT INTO pipeline_runs (
        run_id, repo_name, repo_url, target_branch, status, stage,
        steps, state, detected_vulns, is_verified, pr_url, error, updated_at
    )
    VALUES (
        $1, $2, $3, $4, $5, $6,
        $7::jsonb, $8::jsonb, $9::jsonb, $10, $11, $12, NOW()
    )
    ON CONFLICT (run_id) DO UPDATE SET
        status = EXCLUDED.status,
        stage = EXCLUDED.stage,
        steps = EXCLUDED.steps,
        state = EXCLUDED.state,
        detected_vulns = EXCLUDED.detected_vulns,
        is_verified = EXCLUDED.is_verified,
        pr_url = EXCLUDED.pr_url,
        error = EXCLUDED.error,
        updated_at = NOW();
    """

    try:
        async with pool.acquire() as conn:
            await conn.execute(
                upsert_sql,
                run_id,
                run_data.get("repo_name", "unknown"),
                run_data.get("repo_url", ""),
                run_data.get("target_branch", "main"),
                run_data.get("status", "QUEUED"),
                run_data.get("stage", ""),
                _serialize_json(run_data.get("steps", [])),
                _serialize_json(run_data.get("state", {})),
                _serialize_json(run_data.get("detected_vulns", [])),
                bool(run_data.get("is_verified", False)),
                run_data.get("pr_url"),
                run_data.get("error")
            )
    except Exception as e:
        logger.warning(f"Failed to persist pipeline run {run_id} to PostgreSQL: {e}")


async def load_pipeline_runs(limit: int = 100) -> List[Dict[str, Any]]:
    """Load historical pipeline runs from PostgreSQL ordered chronologically."""
    pool = await get_db_pool()
    if not pool:
        return []

    query = """
    SELECT
        run_id, repo_name, repo_url, target_branch, status, stage,
        steps, state, detected_vulns, is_verified, pr_url, error,
        created_at, updated_at
    FROM (
        SELECT
            run_id, repo_name, repo_url, target_branch, status, stage,
            steps, state, detected_vulns, is_verified, pr_url, error,
            created_at, updated_at
        FROM pipeline_runs
        ORDER BY created_at DESC
        LIMIT $1
    ) recent_runs
    ORDER BY created_at ASC;
    """

    runs: List[Dict[str, Any]] = []
    try:
        async with pool.acquire() as conn:
            rows = await conn.fetch(query, limit)
            for r in rows:
                steps = json.loads(r["steps"]) if isinstance(r["steps"], str) else (r["steps"] or [])
                state = json.loads(r["state"]) if isinstance(r["state"], str) else (r["state"] or {})
                detected = json.loads(r["detected_vulns"]) if isinstance(r["detected_vulns"], str) else (r["detected_vulns"] or [])
                runs.append({
                    "run_id": r["run_id"],
                    "repo_name": r["repo_name"],
                    "repo_url": r["repo_url"],
                    "target_branch": r["target_branch"],
                    "status": r["status"],
                    "stage": r["stage"],
                    "steps": steps,
                    "state": state,
                    "detected_vulns": detected,
                    "is_verified": r["is_verified"],
                    "pr_url": r["pr_url"],
                    "error": r["error"],
                    "created_at": r["created_at"].isoformat() if r["created_at"] else None,
                    "updated_at": r["updated_at"].isoformat() if r["updated_at"] else None
                })
    except Exception as e:
        logger.warning(f"Failed to load historical pipeline runs from PostgreSQL: {e}")

    return runs


async def delete_pipeline_run(run_id: str) -> bool:
    """Delete a specific pipeline run from PostgreSQL."""
    pool = await get_db_pool()
    if not pool:
        return False
    try:
        async with pool.acquire() as conn:
            res = await conn.execute("DELETE FROM pipeline_runs WHERE run_id = $1;", run_id)
            return "DELETE 1" in res
    except Exception as e:
        logger.warning(f"Failed to delete pipeline run {run_id} from PostgreSQL: {e}")
        return False


async def clear_finished_pipeline_runs() -> int:
    """Delete all non-active (completed, failed, stopped, pr_merged, pr_closed) pipeline runs."""
    pool = await get_db_pool()
    if not pool:
        return 0
    try:
        async with pool.acquire() as conn:
            res = await conn.execute("""
                DELETE FROM pipeline_runs 
                WHERE status NOT IN ('RUNNING', 'QUEUED');
            """)
            parts = res.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1])
            return 0
    except Exception as e:
        logger.warning(f"Failed to clear finished pipeline runs from PostgreSQL: {e}")
        return 0


