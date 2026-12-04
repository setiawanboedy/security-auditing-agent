import uuid
import re
import logging
import asyncio
from pathlib import Path
from typing import Dict, Any, Optional, List
from contextlib import asynccontextmanager
from fastapi import FastAPI, BackgroundTasks, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ..schemas.state import SecurityAgentState, VulnerabilityItem
from ..graph.nodes import SecurityAgentNodes
from ..graph.workflow import create_security_agent_graph
from ..config import settings
from ..db.pipeline_db import init_pipeline_db, close_db_pool
from ..db.auth_db import init_auth_table, restore_auth_sessions_to_runtime
from ..db.trace_db import (
    init_trace_table,
    get_llm_analytics_summary,
    get_traces_for_run,
    aggregate_traces,
)
from ..evals.runner import load_latest_eval_report
from ..db.schedule_db import (
    init_schedule_table,
    get_scheduled_repositories,
    get_active_scheduled_repositories,
    save_scheduled_repositories,
    update_repo_last_scan,
    get_scheduler_config,
    save_scheduler_config,
    update_scheduler_last_run,
)
from ..scheduler import (
    CronScheduler,
    get_next_run_iso,
    validate_cron_expression,
    validate_timezone,
)
from .auth import (
    AUTH_COOKIE_NAME,
    PUBLIC_EXEMPT_PATHS,
    extract_http_token,
    get_configured_auth_token,
    get_configured_telegram_webhook_secret,
    is_https_request,
    is_public_readonly_request,
    is_public_showcase_mode,
    is_request_admin,
    is_valid_auth_token,
    is_valid_callback_secret,
    is_valid_telegram_webhook_secret,
)
from .terminal import terminal_router
from .dashboard import dashboard_router
from .github_routes import github_router
from .telegram_bot import telegram_service
from .store import (
    RUNS_STORE,
    sync_all_from_db,
    persist_run,
    ACTIVE_RUN_TASKS,
    stop_run_by_id,
    delete_run_by_id,
    clear_finished_runs,
)

logger = logging.getLogger(__name__)
cron_scheduler = CronScheduler()


async def _run_scheduled_cron_tick() -> None:
    """Invoke scheduled batch scan when the built-in cron matches."""
    try:
        res = await dispatch_scheduled_scans()
        count = res.get("dispatched_count", 0)
        status_label = f"DISPATCHED ({count})" if count > 0 else "NO_ACTIVE_REPOS"
        await update_scheduler_last_run(status_label)
    except Exception as exc:
        logger.error(f"[CronScheduler] Scheduled scan dispatch failed: {exc}", exc_info=True)
        await update_scheduler_last_run(f"ERROR: {type(exc).__name__}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle manager: initializes database, restores auth sessions, scheduler, and pipeline history on startup."""
    await init_pipeline_db()
    await init_auth_table()
    await init_schedule_table()
    await init_trace_table()
    await restore_auth_sessions_to_runtime()
    await sync_all_from_db()
    sched_cfg = await get_scheduler_config()
    try:
        cron_scheduler.configure(
            enabled=sched_cfg.get("enabled", True),
            cron_expr=sched_cfg.get("cron_expr", "0 2 * * *"),
            tz_name=sched_cfg.get("timezone", "Asia/Makassar"),
        )
    except ValueError as exc:
        logger.warning(f"[CronScheduler] Invalid stored config ({exc}); falling back to defaults.")
    await cron_scheduler.start(_run_scheduled_cron_tick)
    telegram_service.nodes = nodes
    await telegram_service.start()
    yield
    await cron_scheduler.stop()
    for task in list(ACTIVE_RUN_TASKS.values()):
        if task and not task.done():
            task.cancel()
    if ACTIVE_RUN_TASKS:
        await asyncio.gather(*ACTIVE_RUN_TASKS.values(), return_exceptions=True)
    await telegram_service.stop()
    await close_db_pool()


app = FastAPI(
    title="Autonomous Security Auditing Agent Core",
    version="0.1.0",
    description="LangGraph-powered Autonomous Security Auditing & Auto-Remediation Bot",
    lifespan=lifespan
)


@app.middleware("http")
async def dashboard_auth_middleware(request: Request, call_next):
    """Enforce DASHBOARD_AUTH_TOKEN on HTTP routes (allowing read-only GETs when PUBLIC_SHOWCASE_MODE=true)."""
    token = get_configured_auth_token()
    is_admin = is_request_admin(request)
    request.state.is_admin = is_admin
    is_telegram_webhook_with_secret = (
        request.url.path == "/api/telegram/webhook"
        and bool(get_configured_telegram_webhook_secret())
    )
    if (
        token
        and request.url.path not in PUBLIC_EXEMPT_PATHS
        and not is_telegram_webhook_with_secret
        and not is_public_readonly_request(request)
    ):
        if not is_admin:
            return JSONResponse(
                status_code=401,
                content={"detail": "Unauthorized: valid DASHBOARD_AUTH_TOKEN required"},
            )
    response = await call_next(request)
    if token and request.query_params.get("token") and is_valid_auth_token(request.query_params.get("token")):
        response.set_cookie(
            key=AUTH_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="lax",
            secure=is_https_request(request),
            path="/",
        )
    return response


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


class ScheduledRepoItem(BaseModel):
    repo_name: str
    repo_url: str
    default_branch: Optional[str] = "main"
    is_active: bool = True


class SaveScheduledReposRequest(BaseModel):
    repositories: List[ScheduledRepoItem]


class SchedulerConfigRequest(BaseModel):
    enabled: bool = True
    cron_expr: str = "0 2 * * *"
    timezone: str = "Asia/Makassar"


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
        pr_url = final_state.get("pr_url")
        RUNS_STORE[run_id]["status"] = "PR_CREATED" if pr_url else "COMPLETED"
        RUNS_STORE[run_id]["state"] = final_state
        RUNS_STORE[run_id]["detected_vulns"] = final_state.get("detected_vulns", [])
        RUNS_STORE[run_id]["is_verified"] = final_state.get("is_verified", False)
        RUNS_STORE[run_id]["pr_url"] = pr_url

        # If any steps remain queued because graph finished early (e.g. no actionable vulns), mark as skipped
        if "steps" in RUNS_STORE[run_id]:
            for step in RUNS_STORE[run_id]["steps"]:
                if step.get("status") == "queued":
                    step["status"] = "skipped"
                    step["duration"] = "0s"
                    step["logs"].append("[INFO] Step skipped: No active vulnerability required remediation.")

        await persist_run(run_id)
        try:
            await update_repo_last_scan(RUNS_STORE[run_id]["repo_name"], RUNS_STORE[run_id]["status"])
        except Exception:
            pass

        logger.info(f"Pipeline run {run_id} finished. PR URL: {final_state.get('pr_url')}")
    except asyncio.CancelledError:
        logger.info(f"Pipeline run {run_id} was cancelled/stopped by user.")
        RUNS_STORE[run_id]["status"] = "STOPPED"
        RUNS_STORE[run_id]["error"] = "Pipeline execution was stopped by user."
        from ..graph.step_logger import StepLogger
        step_logger = StepLogger(run_id)
        step_logger.stop_all_steps("Pipeline execution was stopped by user.")
        await persist_run(run_id)
        try:
            await update_repo_last_scan(RUNS_STORE[run_id]["repo_name"], "STOPPED")
        except Exception:
            pass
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
        try:
            await update_repo_last_scan(RUNS_STORE[run_id]["repo_name"], "FAILED")
        except Exception:
            pass
    finally:
        ACTIVE_RUN_TASKS.pop(run_id, None)


def _resolve_safe_work_dir(run_id: str, repo_name: str, requested_work_dir: Optional[str]) -> str:
    """Resolve an isolated per-run workspace directory and block path traversal outside workspace_path."""
    workspace_root = Path(settings.workspace_path).resolve()
    safe_repo = re.sub(r"[^a-zA-Z0-9._\-]", "_", repo_name).strip("._") or "repo"

    if requested_work_dir:
        candidate = Path(requested_work_dir).resolve()
        if not candidate.is_relative_to(workspace_root):
            raise HTTPException(
                status_code=400,
                detail="Invalid work_dir: must be contained within configured WORKSPACE_PATH.",
            )
        return str(candidate)

    return str(workspace_root / run_id / safe_repo)


async def dispatch_single_scan(
    repo_url: str,
    target_branch: Optional[str] = "main",
    work_dir: Optional[str] = None
) -> Dict[str, Any]:
    """Shared core function to initialize and queue an autonomous audit run."""
    run_id = f"run-{uuid.uuid4().hex[:8]}"
    repo_name = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
    resolved_work_dir = _resolve_safe_work_dir(run_id, repo_name, work_dir)

    initial_state = SecurityAgentState(
        run_id=run_id,
        repo_url=repo_url,
        repo_name=repo_name,
        target_branch=target_branch or "main",
        work_dir=resolved_work_dir
    )

    from ..graph.step_logger import StepLogger
    RUNS_STORE[run_id] = {
        "run_id": run_id,
        "repo_name": repo_name,
        "repo_url": repo_url,
        "target_branch": target_branch or "main",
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

    task = asyncio.create_task(execute_agent_pipeline(run_id, initial_state))
    ACTIVE_RUN_TASKS[run_id] = task

    return {
        "run_id": run_id,
        "status": "QUEUED",
        "repo_name": repo_name,
        "message": f"Scan job {run_id} queued for execution."
    }


@app.get("/health")
async def health_check() -> Dict[str, Any]:
    return {
        "status": "healthy",
        "service": "security-agent-core",
        "version": "0.1.0"
    }


@app.post("/scan/dispatch")
async def dispatch_scan(request: ScanTriggerRequest) -> Dict[str, Any]:
    """Endpoint triggered by n8n or Webhook to start an autonomous audit run."""
    return await dispatch_single_scan(
        repo_url=request.repo_url,
        target_branch=request.target_branch,
        work_dir=request.work_dir
    )


@app.get("/api/schedule/repos")
async def get_schedule_repos_endpoint() -> Dict[str, Any]:
    """Return all user repos with their current schedule status and active scheduled repos."""
    from .github_routes import list_github_repositories
    github_repos = await list_github_repositories()
    scheduled_db_repos = await get_scheduled_repositories()

    sched_map = {r["repo_name"]: r for r in scheduled_db_repos}

    merged_repos = []
    for gr in github_repos:
        r_name = gr.get("name")
        is_sched = sched_map.get(r_name, {}).get("is_active", False) if r_name in sched_map else False
        last_scanned = sched_map.get(r_name, {}).get("last_scanned_at") if r_name in sched_map else None
        last_status = sched_map.get(r_name, {}).get("last_status") if r_name in sched_map else None
        merged_repos.append({
            "repo_name": r_name,
            "full_name": gr.get("full_name"),
            "repo_url": gr.get("clone_url"),
            "default_branch": gr.get("default_branch", "main"),
            "private": gr.get("private", False),
            "language": gr.get("language"),
            "description": gr.get("description"),
            "is_scheduled": is_sched,
            "last_scanned_at": last_scanned,
            "last_status": last_status
        })

    gh_names = {gr.get("name") for gr in github_repos}
    for sr in scheduled_db_repos:
        if sr["repo_name"] not in gh_names:
            merged_repos.append({
                "repo_name": sr["repo_name"],
                "full_name": sr["repo_name"],
                "repo_url": sr["repo_url"],
                "default_branch": sr["default_branch"],
                "private": False,
                "language": None,
                "description": "Custom Scheduled Repository",
                "is_scheduled": sr["is_active"],
                "last_scanned_at": sr.get("last_scanned_at"),
                "last_status": sr.get("last_status")
            })

    active_count = sum(1 for r in merged_repos if r["is_scheduled"])
    return {
        "repositories": merged_repos,
        "total": len(merged_repos),
        "active_scheduled_count": active_count
    }


@app.post("/api/schedule/repos")
async def save_schedule_repos_endpoint(req: SaveScheduledReposRequest) -> Dict[str, Any]:
    """Save user's multi-select repository configuration for scheduled scans."""
    repos_dict = [r.model_dump() for r in req.repositories]
    ok = await save_scheduled_repositories(repos_dict)
    return {
        "status": "success" if ok else "error",
        "count": len(req.repositories),
        "message": f"Successfully updated {len(req.repositories)} scheduled repositories."
    }


@app.get("/api/schedule/config")
async def get_schedule_config_endpoint() -> Dict[str, Any]:
    """Return built-in cron scheduler configuration and computed next run timestamp."""
    cfg = await get_scheduler_config()
    try:
        next_run_at = get_next_run_iso(cfg["cron_expr"], cfg["timezone"]) if cfg.get("enabled") else None
    except ValueError:
        next_run_at = None
    return {
        **cfg,
        "next_run_at": next_run_at,
    }


@app.post("/api/schedule/config")
async def save_schedule_config_endpoint(req: SchedulerConfigRequest) -> Dict[str, Any]:
    """Validate, persist, and apply built-in cron scheduler settings immediately."""
    try:
        normalized_expr = validate_cron_expression(req.cron_expr)
        validate_timezone(req.timezone)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    tz_clean = req.timezone.strip() or "UTC"
    cfg = await save_scheduler_config(req.enabled, normalized_expr, tz_clean)
    cron_scheduler.configure(req.enabled, normalized_expr, tz_clean)
    next_run_at = get_next_run_iso(normalized_expr, tz_clean) if req.enabled else None
    return {
        "status": "success",
        **cfg,
        "next_run_at": next_run_at,
        "message": "Built-in cron schedule updated."
    }


@app.post("/scan/scheduled/dispatch")
async def dispatch_scheduled_scans() -> Dict[str, Any]:
    """Trigger scans for all repositories configured as active in scheduled_repositories."""
    active_repos = await get_active_scheduled_repositories()
    if not active_repos:
        return {
            "status": "no_repos",
            "message": "No active repositories configured for scheduled audit. Configure repositories in Dashboard UI.",
            "dispatched_count": 0,
            "runs": []
        }

    dispatched = []
    for repo in active_repos:
        repo_url = repo["repo_url"]
        branch = repo.get("default_branch", "main")
        res = await dispatch_single_scan(repo_url=repo_url, target_branch=branch)
        dispatched.append(res)
        await update_repo_last_scan(repo["repo_name"], "QUEUED")

    return {
        "status": "dispatched",
        "dispatched_count": len(dispatched),
        "message": f"Dispatched scheduled audit for {len(dispatched)} repositories.",
        "runs": dispatched
    }


@app.post("/scan/batch")
async def dispatch_batch_scans(request: BatchScanTriggerRequest) -> Dict[str, Any]:
    """Dispatch scans for multiple specified repositories in batch."""
    dispatched = []
    for repo_url in request.repositories:
        res = await dispatch_single_scan(repo_url=repo_url, target_branch=request.target_branch)
        dispatched.append(res)
    return {
        "status": "dispatched",
        "dispatched_count": len(dispatched),
        "runs": dispatched
    }


@app.post("/scan/stop")
@app.post("/scan/stop/{run_id}")
async def stop_pipeline_run(run_id: Optional[str] = None) -> Dict[str, Any]:
    """Stop/cancel an actively running or queued security pipeline run."""
    return await stop_run_by_id(run_id)


@app.post("/api/scan/{run_id}/rerun")
@app.post("/api/runs/{run_id}/rerun")
async def rerun_pipeline(run_id: str) -> Dict[str, Any]:
    """Re-queue a fresh security audit run using the same repository and target branch."""
    if run_id not in RUNS_STORE:
        raise HTTPException(status_code=404, detail="Scan run not found.")

    existing = RUNS_STORE[run_id]
    if existing.get("status") in {"QUEUED", "RUNNING"}:
        raise HTTPException(status_code=400, detail="Cannot rerun while pipeline is still active.")

    state = existing.get("state") or {}
    repo_url = existing.get("repo_url") or state.get("repo_url")
    if not repo_url:
        raise HTTPException(status_code=400, detail="Original run does not have a repository URL.")

    target_branch = existing.get("target_branch") or state.get("target_branch") or "main"
    res = await dispatch_single_scan(repo_url=repo_url, target_branch=target_branch)
    res["reran_from"] = run_id
    return res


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


@app.delete("/api/runs/{run_id}")
async def delete_run_endpoint(run_id: str) -> Dict[str, Any]:
    """Delete a single pipeline run from store and PostgreSQL database."""
    return await delete_run_by_id(run_id)


@app.post("/api/runs/clear")
@app.delete("/api/runs/clear")
async def clear_finished_runs_endpoint() -> Dict[str, Any]:
    """Prune all completed, stopped, failed, or merged runs from store and PostgreSQL."""
    return await clear_finished_runs()


@app.post("/remediate/callback")
async def handle_human_callback(request: ApprovalCallbackRequest, http_request: Request) -> Dict[str, Any]:
    """Callback endpoint for n8n when a human clicks Approve or Reject on Telegram/Slack."""
    if not is_valid_callback_secret(http_request):
        raise HTTPException(status_code=401, detail="Unauthorized: invalid callback secret.")

    run_id = request.run_id
    if run_id not in RUNS_STORE:
        raise HTTPException(status_code=404, detail="Scan run not found.")

    run_data = RUNS_STORE[run_id]
    current_state_dict = dict(run_data.get("state", {}))
    current_state_dict["run_id"] = run_id
    current_state_dict["human_approved"] = request.approved

    if request.approved:
        # Check if PR already exists (Option A) -> Merge it!
        existing_pr = run_data.get("pr_url") or run_data.get("state", {}).get("pr_url")
        if existing_pr:
            pr_number = None
            if "/pull/" in existing_pr:
                try:
                    pr_number = int(existing_pr.rstrip("/").split("/")[-1])
                except Exception:
                    pass
            repo_url = run_data.get("repo_url", "")
            owner = "my-org"
            repo_name = run_data.get("repo_name", "repo")
            match = re.search(r"github\.com[/:]([\w\-]+)/([\w\-]+)", repo_url)
            if match:
                owner, repo_name = match.group(1), match.group(2).replace(".git", "")

            if pr_number:
                from ..vcs.github import GitHubClient
                gh = GitHubClient()
                merge_res = await gh.merge_pull_request(
                    repo_owner=owner,
                    repo_name=repo_name,
                    pull_number=pr_number,
                    commit_title=f"fix(security): merge remediation PR #{pr_number}",
                    merge_method="squash"
                )
                if merge_res.get("merged"):
                    run_data["status"] = "PR_MERGED"
                    await persist_run(run_id)
                    return {
                        "status": "merged",
                        "message": f"Human approval granted. Pull Request #{pr_number} merged successfully.",
                        "pr_url": existing_pr,
                        "sha": merge_res.get("sha")
                    }
                else:
                    return {
                        "status": "merge_failed",
                        "message": f"Merge failed: {merge_res.get('message')}",
                        "pr_url": existing_pr
                    }

        # If no PR exists yet, deliver PR
        SecurityAgentState(**current_state_dict)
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
async def handle_telegram_webhook(request: Dict[str, Any], http_request: Request) -> Dict[str, Any]:
    """Webhook endpoint for receiving Telegram updates directly if webhook mode is used."""
    if not is_valid_telegram_webhook_secret(http_request):
        raise HTTPException(status_code=401, detail="Unauthorized: invalid Telegram webhook secret.")
    if "callback_query" in request:
        asyncio.create_task(telegram_service.process_callback_query(request["callback_query"]))
    elif "message" in request:
        asyncio.create_task(telegram_service.process_message(request["message"]))
    return {"ok": True}


@app.get("/api/analytics/llm")
async def get_llm_analytics(days: int = 30) -> Dict[str, Any]:
    """Return aggregated LLM observability & FinOps telemetry metrics."""
    return await get_llm_analytics_summary(days=days)


@app.get("/api/analytics/evals")
async def get_eval_analytics() -> Dict[str, Any]:
    """Return the latest curated ground-truth AI evaluation benchmark report."""
    report = load_latest_eval_report()
    if not report:
        return {
            "available": False,
            "message": "No evaluation report found. Run `python scripts/run_evals.py` to generate one.",
        }
    return {"available": True, **report}


@app.get("/api/analytics/overview")
async def get_analytics_overview(days: int = 30) -> Dict[str, Any]:
    """Return unified AI Analytics payload (LLM FinOps telemetry + Eval benchmark + Pipeline stats)."""
    llm_summary = await get_llm_analytics_summary(days=days)
    eval_report = load_latest_eval_report()

    runs = list(RUNS_STORE.values())
    prs_created = sum(1 for r in runs if r.get("status") in ("PR_CREATED", "PR_MERGED") or r.get("pr_url"))
    prs_merged = sum(1 for r in runs if r.get("status") == "PR_MERGED")
    verified_runs = sum(1 for r in runs if r.get("is_verified"))
    poc_verified_runs = 0
    for r in runs:
        st = r.get("state") or {}
        poc = st.get("poc_verification") if isinstance(st, dict) else None
        if isinstance(poc, dict) and poc.get("status") == "red_to_green_passed":
            poc_verified_runs += 1

    return {
        "llm": llm_summary,
        "evals": ({"available": True, **eval_report} if eval_report else {"available": False}),
        "pipeline": {
            "total_runs": len(runs),
            "verified_runs": verified_runs,
            "prs_created": prs_created,
            "prs_merged": prs_merged,
            "poc_verified_runs": poc_verified_runs,
        },
    }


class AdminUnlockRequest(BaseModel):
    token: str


@app.get("/api/auth/session")
async def get_auth_session_status(request: Request) -> Dict[str, Any]:
    """Return current session privileges so the Dashboard renders Read-Only Showcase vs Admin controls."""
    return {
        "auth_required": bool(get_configured_auth_token()),
        "is_admin": is_request_admin(request),
        "public_showcase_mode": is_public_showcase_mode(),
    }


@app.post("/api/auth/unlock")
async def unlock_admin_session(payload: AdminUnlockRequest, request: Request) -> JSONResponse:
    """Validate DASHBOARD_AUTH_TOKEN and set an HttpOnly admin session cookie."""
    token = get_configured_auth_token()
    if not token:
        return JSONResponse({"status": "unlocked", "is_admin": True, "auth_required": False})
    if not is_valid_auth_token(payload.token):
        raise HTTPException(status_code=401, detail="Invalid DASHBOARD_AUTH_TOKEN.")

    resp = JSONResponse({"status": "unlocked", "is_admin": True, "auth_required": True})
    resp.set_cookie(
        key=AUTH_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
        path="/",
    )
    return resp


@app.post("/api/auth/logout")
async def lock_admin_session() -> JSONResponse:
    """Clear the admin session cookie and return to Read-Only Showcase Mode."""
    resp = JSONResponse({"status": "locked", "is_admin": False})
    resp.delete_cookie(key=AUTH_COOKIE_NAME, path="/")
    return resp


@app.get("/api/runs/{run_id}/traces")
async def get_run_llm_traces(run_id: str) -> Dict[str, Any]:
    """Return ordered LLM invocation traces and summary metrics for a specific run."""
    traces = await get_traces_for_run(run_id)
    summary = aggregate_traces(traces)
    summary.pop("recent_traces", None)
    return {
        "run_id": run_id,
        "summary": summary,
        "traces": traces,
    }
