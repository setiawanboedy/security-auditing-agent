from fastapi import FastAPI, BackgroundTasks, HTTPException
from pydantic import BaseModel
from typing import Dict, Any, Optional

from ..schemas.state import SecurityAgentState
from ..config import settings

app = FastAPI(
    title="Autonomous Security Auditing Agent Core",
    version="0.1.0",
    description="LangGraph-powered Autonomous Security Auditing & Auto-Remediation Bot"
)


class ScanTriggerRequest(BaseModel):
    repo_url: str
    target_branch: Optional[str] = "main"
    work_dir: Optional[str] = None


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
    repo_name = request.repo_url.rstrip("/").split("/")[-1].replace(".git", "")
    work_dir = request.work_dir or f"{settings.workspace_path}/{repo_name}"

    # Initialize State
    initial_state = SecurityAgentState(
        repo_url=request.repo_url,
        repo_name=repo_name,
        target_branch=request.target_branch or "main",
        work_dir=work_dir
    )

    # Note: State machine execution will be attached in Fase 2
    return {
        "status": "dispatched",
        "repo_name": repo_name,
        "work_dir": work_dir,
        "message": "Scan job successfully queued."
    }
