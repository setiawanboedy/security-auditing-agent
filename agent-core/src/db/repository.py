import logging
from typing import Optional, List, Dict, Any
from ..schemas.state import VulnerabilityItem

logger = logging.getLogger(__name__)


class VulnerabilityRepository:
    """Handles persistence of scan runs, findings, and patch attempts to PostgreSQL."""

    def __init__(self, pool=None):
        self.pool = pool

    async def record_scan_run(self, repo_url: str, repo_name: str, target_branch: str) -> Optional[int]:
        if not self.pool:
            logger.warning("Database pool not configured. Skipping scan run persistence.")
            return None

        query = """
        INSERT INTO scan_runs (repo_url, repo_name, target_branch, status)
        VALUES ($1, $2, $3, 'SCANNING')
        RETURNING id;
        """
        async with self.pool.acquire() as conn:
            return await conn.fetchval(query, repo_url, repo_name, target_branch)

    async def update_scan_status(self, run_id: int, status: str, error_message: Optional[str] = None):
        if not self.pool or not run_id:
            return

        query = """
        UPDATE scan_runs
        SET status = $2, error_message = $3, updated_at = CURRENT_TIMESTAMP
        WHERE id = $1;
        """
        async with self.pool.acquire() as conn:
            await conn.execute(query, run_id, status, error_message)

    async def save_vulnerabilities(self, run_id: int, items: List[VulnerabilityItem]):
        if not self.pool or not run_id or not items:
            return

        query = """
        INSERT INTO vulnerabilities (
            scan_run_id, vuln_id, source, severity, target_file,
            description, package_name, installed_version, fixed_version,
            line_start, line_end, code_snippet, is_reachable
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        ON CONFLICT (scan_run_id, vuln_id, target_file) DO NOTHING;
        """
        async with self.pool.acquire() as conn:
            for item in items:
                await conn.execute(
                    query,
                    run_id,
                    item.vuln_id,
                    item.source,
                    item.severity,
                    item.target_file,
                    item.description,
                    item.package_name,
                    item.installed_version,
                    item.fixed_version,
                    item.line_start,
                    item.line_end,
                    item.code_snippet,
                    item.is_reachable
                )

    async def is_cve_already_resolved(self, repo_name: str, vuln_id: str) -> bool:
        """Check if this CVE has already been remediated in previous runs for this repo."""
        if not self.pool:
            return False

        query = """
        SELECT EXISTS (
            SELECT 1 FROM vulnerabilities v
            JOIN scan_runs r ON v.scan_run_id = r.id
            WHERE r.repo_name = $1 AND v.vuln_id = $2 AND v.status IN ('PATCHED', 'VERIFIED')
        );
        """
        async with self.pool.acquire() as conn:
            return await conn.fetchval(query, repo_name, vuln_id)


class PipelineRunRepository:
    """Repository handling persistence of pipeline runs, logs, and state in PostgreSQL."""

    def __init__(self, pool=None):
        self.pool = pool

    async def _resolve_pool(self):
        if self.pool is not None:
            return self.pool
        from .pipeline_db import get_db_pool
        return await get_db_pool()

    async def save_run(self, run_data: Dict[str, Any]):
        """Persist or update a pipeline run."""
        from .pipeline_db import save_pipeline_run
        await save_pipeline_run(run_data)

    async def load_runs(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Retrieve recent pipeline runs ordered chronologically."""
        from .pipeline_db import load_pipeline_runs
        return await load_pipeline_runs(limit=limit)


class AuthSessionRepository:
    """Repository handling persistence of authentication sessions (GitHub, Gemini) in PostgreSQL."""

    def __init__(self, pool=None):
        self.pool = pool

    async def save_session(
        self,
        provider: str,
        token: str,
        auth_type: str = "oauth",
        account_info: Optional[Dict[str, Any]] = None
    ):
        """Save or update an authentication session."""
        from .auth_db import save_auth_session
        await save_auth_session(provider, token, auth_type, account_info)

    async def get_session(self, provider: str) -> Optional[Dict[str, Any]]:
        """Retrieve an authentication session by provider."""
        from .auth_db import get_auth_session
        return await get_auth_session(provider)

    async def delete_session(self, provider: str):
        """Remove an authentication session."""
        from .auth_db import delete_auth_session
        await delete_auth_session(provider)



