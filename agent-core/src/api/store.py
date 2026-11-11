import logging
from typing import Dict, Any

logger = logging.getLogger(__name__)

# Fast in-memory cache for active and historical pipeline runs
RUNS_STORE: Dict[str, Dict[str, Any]] = {}

# Active asyncio Tasks for cancellation
ACTIVE_RUN_TASKS: Dict[str, Any] = {}


async def persist_run(run_id: str):
    """Save the current state of a run in RUNS_STORE to PostgreSQL."""
    run_data = RUNS_STORE.get(run_id)
    if not run_data:
        return
    try:
        from ..db.pipeline_db import save_pipeline_run
        await save_pipeline_run(run_data)
    except Exception as e:
        logger.warning(f"Failed to persist run {run_id} to database: {e}")


async def sync_all_from_db():
    """Load historical pipeline runs from PostgreSQL into RUNS_STORE on startup."""
    try:
        from ..db.pipeline_db import load_pipeline_runs
        db_runs = await load_pipeline_runs()
        for r in db_runs:
            RUNS_STORE[r["run_id"]] = r
        logger.info(f"Loaded {len(db_runs)} historical pipeline runs from PostgreSQL into RUNS_STORE.")
    except Exception as e:
        logger.warning(f"Failed to sync historical runs from database: {e}")
