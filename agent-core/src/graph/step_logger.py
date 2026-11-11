import time
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone


class StepLogger:
    """Manages real-time execution steps and logs for a pipeline run in RUNS_STORE."""

    DEFAULT_STEPS = [
        {"id": "clone_and_scan", "name": "Set up workspace & Run Static Scanners (Trivy + Semgrep)"},
        {"id": "reachability_triage", "name": "Reachability Triage & AST Import Checking"},
        {"id": "patch_generation", "name": "Autonomous Patch Engineering (Gemini 3.8 Flash)"},
        {"id": "sandbox_verification", "name": "Ephemeral Docker Sandbox Testing (--network none)"},
        {"id": "pr_delivery", "name": "Deliver Pull Request & Audit Report"}
    ]

    def __init__(self, run_id: str, store: Optional[Dict[str, Any]] = None):
        self.run_id = run_id
        if store is None:
            try:
                from ..api.store import RUNS_STORE
                self.store = RUNS_STORE
            except Exception:
                self.store = {}
        else:
            self.store = store

        self._step_start_times: Dict[str, float] = {}
        self._init_steps()

    def _init_steps(self):
        if self.run_id in self.store:
            if "steps" not in self.store[self.run_id] or not self.store[self.run_id]["steps"]:
                self.store[self.run_id]["steps"] = [
                    {
                        "id": s["id"],
                        "name": s["name"],
                        "status": "queued",  # queued, in_progress, completed, failed
                        "duration": "0s",
                        "logs": []
                    }
                    for s in self.DEFAULT_STEPS
                ]

    def _get_step(self, step_id: str) -> Optional[Dict[str, Any]]:
        run_data = self.store.get(self.run_id)
        if not run_data or "steps" not in run_data:
            return None
        for step in run_data["steps"]:
            if step["id"] == step_id:
                return step
        return None

    def _trigger_db_sync(self):
        try:
            import asyncio
            from ..api.store import persist_run
            loop = asyncio.get_running_loop()
            loop.create_task(persist_run(self.run_id))
        except Exception:
            pass

    def start_step(self, step_id: str, message: Optional[str] = None):
        self._init_steps()
        step = self._get_step(step_id)
        if step:
            step["status"] = "in_progress"
            self._step_start_times[step_id] = time.time()
            if message:
                self.log(step_id, message)
            self._trigger_db_sync()

    def log(self, step_id: str, message: str, level: str = "INFO"):
        self._init_steps()
        step = self._get_step(step_id)
        if step:
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
            formatted = f"[{ts}] [{level.upper()}] {message}"
            step["logs"].append(formatted)
            if level.upper() in ("OK", "ERROR"):
                self._trigger_db_sync()

    def complete_step(self, step_id: str, message: Optional[str] = None):
        step = self._get_step(step_id)
        if step:
            step["status"] = "completed"
            start_t = self._step_start_times.get(step_id)
            if start_t:
                elapsed = round(time.time() - start_t, 1)
                step["duration"] = f"{elapsed}s"
            if message:
                self.log(step_id, message, level="OK")
            self._trigger_db_sync()

    def fail_step(self, step_id: str, error_message: str):
        step = self._get_step(step_id)
        if step:
            step["status"] = "failed"
            start_t = self._step_start_times.get(step_id)
            if start_t:
                elapsed = round(time.time() - start_t, 1)
                step["duration"] = f"{elapsed}s"
            self.log(step_id, error_message, level="ERROR")
            self._trigger_db_sync()

    def stop_all_steps(self, reason: str = "Pipeline execution was stopped by user."):
        self._init_steps()
        run_data = self.store.get(self.run_id)
        if not run_data or "steps" not in run_data:
            return
        for step in run_data["steps"]:
            if step["status"] == "in_progress":
                step["status"] = "failed"
                start_t = self._step_start_times.get(step["id"])
                if start_t:
                    elapsed = round(time.time() - start_t, 1)
                    step["duration"] = f"{elapsed}s"
                self.log(step["id"], reason, level="WARN")
            elif step["status"] == "queued":
                step["status"] = "failed"
        self._trigger_db_sync()
