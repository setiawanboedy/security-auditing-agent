import uuid
import logging
import asyncio
from typing import Dict, Any, Optional, List
from contextlib import asynccontextmanager
from fastapi import FastAPI, BackgroundTasks, HTTPException
from pydantic import BaseModel, Field

from ..schemas.state import SecurityAgentState, VulnerabilityItem
from ..graph.nodes import SecurityAgentNodes
from ..graph.workflow import create_security_agent_graph
from ..config import settings
from ..db.pipeline_db import init_pipeline_db, close_db_pool
from ..db.auth_db import init_auth_table, restore_auth_sessions_to_runtime
from .terminal import terminal_router
from .dashboard import dashboard_router
from .github_routes import github_router
from .telegram_bot import telegram_service
from .store import RUNS_STORE, sync_all_from_db, persist_run, ACTIVE_RUN_TASKS

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle manager: initializes database, restores auth sessions and pipeline history on startup."""
    await init_pipeline_db()
    await init_auth_table()
    await restore_auth_sessions_to_runtime()
    await sync_all_from_db()
    telegram_service.nodes = nodes
    await telegram_service.start()
    yield
    await telegram_service.stop()
    await close_db_pool()


app = FastAPI(
    title="Autonomous Security Auditing Agent Core",
    version="0.1.0",
    description="LangGraph-powered Autonomous Security Auditing & Auto-Remediation Bot",
    lifespan=lifespan
)

# Include Dashboard, Web Terminal, and GitHub routers
app.include_router(dashboard_router)
app.include_router(terminal_router)
app.include_router(github_router)

# Initialize compiled LangGraph workflow
nodes = SecurityAgentNodes()
agent_graph = create_security_agent_graph(nodes)


class ScanTriggerRequest(BaseModel):
    repo_url: str
    target_branch: Optional[str] = "main"
    work_dir: Optional[str] = None


class BatchScanTriggerRequest(BaseModel):
    repositories: List[str]
    target_branch: Optional[str] = "main"


class ApprovalCallbackRequest(BaseModel):
    run_id: str
    vuln_id: str
    approved: bool = True
    feedback: Optional[str] = None


async def execute_agent_pipeline(run_id: str, initial_state: SecurityAgentState):
    """Background task executing the LangGraph pipeline."""
    try:
        RUNS_STORE[run_id]["status"] = "RUNNING"
        RUNS_STORE[run_id]["stage"] = "scanning_and_triaging"
        await persist_run(run_id)

        # Invoke LangGraph
        result = await agent_graph.ainvoke(initial_state)

        # Update store with final state results
        final_state = result if isinstance(result, dict) else result.model_dump()
        RUNS_STORE[run_id]["status"] = "COMPLETED"
        RUNS_STORE[run_id]["state"] = final_state
        RUNS_STORE[run_id]["detected_vulns"] = final_state.get("detected_vulns", [])
        RUNS_STORE[run_id]["is_verified"] = final_state.get("is_verified", False)
        RUNS_STORE[run_id]["pr_url"] = final_state.get("pr_url")

        # If any steps remain queued because graph finished early (e.g. no actionable vulns), mark as skipped
        if "steps" in RUNS_STORE[run_id]:
            for step in RUNS_STORE[run_id]["steps"]:
                if step.get("status") == "queued":
                    step["status"] = "skipped"
                    step["duration"] = "0s"
                    step["logs"].append("[INFO] Step skipped: No active vulnerability required remediation.")

        await persist_run(run_id)

        logger.info(f"Pipeline run {run_id} finished. PR URL: {final_state.get('pr_url')}")
    except asyncio.CancelledError:
        logger.info(f"Pipeline run {run_id} was cancelled/stopped by user.")
        RUNS_STORE[run_id]["status"] = "STOPPED"
        RUNS_STORE[run_id]["error"] = "Pipeline execution was stopped by user."
        from ..graph.step_logger import StepLogger
        step_logger = StepLogger(run_id)
        step_logger.stop_all_steps("Pipeline execution was stopped by user.")
        await persist_run(run_id)
        raise
    except Exception as e:
        logger.error(f"Pipeline run {run_id} encountered an error: {repr(e)}", exc_info=True)
        RUNS_STORE[run_id]["status"] = "FAILED"
        err_msg = str(e) or repr(e)
        RUNS_STORE[run_id]["error"] = err_msg

        # Update in_progress step to failed if any
        if "steps" in RUNS_STORE[run_id]:
            for step in RUNS_STORE[run_id]["steps"]:
                if step.get("status") == "in_progress":
                    step["status"] = "failed"
                    step["logs"].append(f"[ERROR] Step execution aborted: {err_msg}")
        await persist_run(run_id)
    finally:
        ACTIVE_RUN_TASKS.pop(run_id, None)


@app.get("/health")
async def health_check() -> Dict[str, Any]:
    return {
        "status": "healthy",
        "service": "security-agent-core",
        "version": "0.1.0"
    }


@app.post("/scan/dispatch")
async def dispatch_scan(request: ScanTriggerRequest, background_tasks: BackgroundTasks) -> Dict[str, Any]:
    """Endpoint triggered by n8n or Webhook to start an autonomous audit run."""
    run_id = f"run-{uuid.uuid4().hex[:8]}"
    repo_name = request.repo_url.rstrip("/").split("/")[-1].replace(".git", "")
    work_dir = request.work_dir or f"{settings.workspace_path}/{repo_name}"

    initial_state = SecurityAgentState(
        run_id=run_id,
        repo_url=request.repo_url,
        repo_name=repo_name,
        target_branch=request.target_branch or "main",
        work_dir=work_dir
    )

    from ..graph.step_logger import StepLogger
    RUNS_STORE[run_id] = {
        "run_id": run_id,
        "repo_name": repo_name,
        "repo_url": request.repo_url,
        "target_branch": request.target_branch or "main",
        "status": "QUEUED",
        "stage": "initialized",
        "steps": [
            {
                "id": s["id"],
                "name": s["name"],
                "status": "queued",
                "duration": "0s",
                "logs": []
            }
            for s in StepLogger.DEFAULT_STEPS
        ],
        "state": initial_state.model_dump(),
        "detected_vulns": [],
        "is_verified": False,
        "pr_url": None
    }
    await persist_run(run_id)

    # Dispatch to background task execution and retain task handle for cancellation
    task = asyncio.create_task(execute_agent_pipeline(run_id, initial_state))
    ACTIVE_RUN_TASKS[run_id] = task

    return {
        "run_id": run_id,
        "status": "QUEUED",
        "repo_name": repo_name,
        "message": f"Scan job {run_id} queued for execution."
    }


@app.post("/scan/stop")
@app.post("/api/scan/stop")
@app.post("/scan/stop/{run_id}")
@app.post("/api/scan/{run_id}/stop")
async def stop_pipeline_run(run_id: Optional[str] = None) -> Dict[str, Any]:
    """Stop/cancel an actively running or queued security pipeline run."""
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

    if current_status in ("COMPLETED", "FAILED", "STOPPED", "REJECTED", "PR_CREATED"):
        return {
            "run_id": target_run_id,
            "status": current_status,
            "message": f"Pipeline run {target_run_id} is already in terminal state: {current_status}."
        }

    # Cancel active asyncio task if present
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


@app.get("/scan/status/{run_id}")
@app.get("/api/runs/{run_id}")
async def get_scan_status(run_id: str) -> Dict[str, Any]:
    """Check progress, status, and results of a scan run."""
    if run_id not in RUNS_STORE:
        raise HTTPException(status_code=404, detail="Scan run not found.")
    return RUNS_STORE[run_id]


@app.get("/api/runs")
async def list_runs() -> List[Dict[str, Any]]:
    """List all active and completed runs."""
    return list(RUNS_STORE.values())


@app.post("/remediate/callback")
async def handle_human_callback(request: ApprovalCallbackRequest) -> Dict[str, Any]:
    """Callback endpoint for n8n when a human clicks Approve or Reject on Telegram/Slack."""
    run_id = request.run_id
    if run_id not in RUNS_STORE:
        raise HTTPException(status_code=404, detail="Scan run not found.")

    run_data = RUNS_STORE[run_id]
    current_state_dict = dict(run_data.get("state", {}))
    current_state_dict["run_id"] = run_id
    current_state_dict["human_approved"] = request.approved

    if request.approved:
        # Deliver PR
        current_state = SecurityAgentState(**current_state_dict)
        delivery_res = await nodes.pr_delivery_node(current_state_dict)
        pr_url = delivery_res.get("pr_url")
        run_data["pr_url"] = pr_url
        run_data["status"] = "PR_CREATED"
        await persist_run(run_id)
        return {
            "status": "approved",
            "message": "Human approval granted. Pull Request submitted.",
            "pr_url": pr_url
        }
    else:
        run_data["status"] = "REJECTED"
        await persist_run(run_id)
        return {
            "status": "rejected",
            "message": f"Remediation rejected by human reviewer. Reason: {request.feedback or 'None'}"
        }


@app.post("/api/telegram/webhook")
async def handle_telegram_webhook(request: Dict[str, Any]) -> Dict[str, Any]:
    """Webhook endpoint for receiving Telegram updates directly if webhook mode is used."""
    if "callback_query" in request:
        asyncio.create_task(telegram_service.process_callback_query(request["callback_query"]))
    elif "message" in request:
        asyncio.create_task(telegram_service.process_message(request["message"]))
    return {"ok": True}
