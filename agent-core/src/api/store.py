import asyncio
import logging
from typing import Dict, Any, Optional, Set
from fastapi import HTTPException

logger = logging.getLogger(__name__)

# Fast in-memory cache for active and historical pipeline runs
RUNS_STORE: Dict[str, Dict[str, Any]] = {}

# Active asyncio Tasks for cancellation
ACTIVE_RUN_TASKS: Dict[str, Any] = {}

# Terminal states that must not be overwritten by /stop
TERMINAL_RUN_STATUSES = {
    "COMPLETED",
    "FAILED",
    "STOPPED",
    "REJECTED",
    "PR_CREATED",
    "PR_MERGED",
    "PR_CLOSED",
}

# Per-run locks to serialize DB upserts and prevent out-of-order overwrites
_PERSIST_LOCKS: Dict[str, asyncio.Lock] = {}
_BACKGROUND_PERSIST_TASKS: Set[asyncio.Task] = set()


def _get_persist_lock(run_id: str) -> asyncio.Lock:
    lock = _PERSIST_LOCKS.get(run_id)
    if lock is None:
        lock = asyncio.Lock()
        _PERSIST_LOCKS[run_id] = lock
    return lock


async def persist_run(run_id: str):
    """Save the current state of a run in RUNS_STORE to PostgreSQL (serialized per run_id)."""
    lock = _get_persist_lock(run_id)
    async with lock:
        run_data = RUNS_STORE.get(run_id)
        if not run_data:
            return
        try:
            from ..db.pipeline_db import save_pipeline_run
            await save_pipeline_run(run_data)
        except Exception as e:
            logger.warning(f"Failed to persist run {run_id} to database: {e}")


def schedule_persist_run(run_id: str):
    """Schedule a tracked background persist task without losing task references."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    task = loop.create_task(persist_run(run_id))
    _BACKGROUND_PERSIST_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_PERSIST_TASKS.discard)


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


async def stop_run_by_id(run_id: Optional[str] = None) -> Dict[str, Any]:
    """Shared handler to cancel an active/queued pipeline run without clobbering terminal states."""
    target_run_id = run_id
    if not target_run_id:
        for r_id in reversed(list(RUNS_STORE.keys())):
            if RUNS_STORE[r_id].get("status") in ("RUNNING", "QUEUED"):
                target_run_id = r_id
                break

    if not target_run_id:
        return {
            "status": "idle",
            "message": "No active or queued pipeline runs to stop."
        }

    if target_run_id not in RUNS_STORE:
        raise HTTPException(status_code=404, detail=f"Pipeline run {target_run_id} not found.")

    run_data = RUNS_STORE[target_run_id]
    current_status = run_data.get("status")

    if current_status in TERMINAL_RUN_STATUSES:
        return {
            "run_id": target_run_id,
            "status": current_status,
            "message": f"Pipeline run {target_run_id} is already in terminal state: {current_status}."
        }

    task = ACTIVE_RUN_TASKS.get(target_run_id)
    if task and not task.done():
        task.cancel()

    run_data["status"] = "STOPPED"
    run_data["error"] = "Pipeline execution was stopped by user."
    from ..graph.step_logger import StepLogger
    step_logger = StepLogger(target_run_id)
    step_logger.stop_all_steps("Pipeline execution was stopped by user.")
    await persist_run(target_run_id)

    logger.info(f"Pipeline run {target_run_id} stopped by user.")
    return {
        "run_id": target_run_id,
        "status": "STOPPED",
        "message": f"Pipeline run {target_run_id} successfully stopped."
    }


async def delete_run_by_id(run_id: str) -> Dict[str, Any]:
    """Shared handler to delete a single non-active pipeline run from memory and PostgreSQL."""
    if run_id not in RUNS_STORE:
        raise HTTPException(status_code=404, detail="Scan run not found.")

    run_data = RUNS_STORE[run_id]
    if run_data.get("status") in ("RUNNING", "QUEUED"):
        raise HTTPException(status_code=400, detail="Cannot delete an active or queued run. Stop it first.")

    RUNS_STORE.pop(run_id, None)
    _PERSIST_LOCKS.pop(run_id, None)
    from ..db.pipeline_db import delete_pipeline_run
    await delete_pipeline_run(run_id)

    return {
        "status": "deleted",
        "run_id": run_id,
        "message": f"Run {run_id} successfully deleted."
    }


async def clear_finished_runs() -> Dict[str, Any]:
    """Shared handler to prune all non-active runs from memory and PostgreSQL."""
    to_delete = [
        r_id for r_id, r in list(RUNS_STORE.items())
        if r.get("status") not in ("RUNNING", "QUEUED")
    ]
    for r_id in to_delete:
        RUNS_STORE.pop(r_id, None)
        _PERSIST_LOCKS.pop(r_id, None)

    from ..db.pipeline_db import clear_finished_pipeline_runs
    db_count = await clear_finished_pipeline_runs()

    deleted_count = max(len(to_delete), db_count)
    return {
        "status": "cleared",
        "deleted_count": deleted_count,
        "message": f"Successfully cleared {deleted_count} finished runs."
    }
