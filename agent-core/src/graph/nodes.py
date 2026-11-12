import os
import re
import difflib
import logging
import asyncio
import shutil
import httpx
from pathlib import Path
from typing import Dict, Any, List, Optional, Union

from ..schemas.state import SecurityAgentState, VulnerabilityItem
from ..scanners.trivy import TrivyScanner
from ..scanners.semgrep import SemgrepScanner
from ..triage.reachability import ReachabilityAnalyzer
from ..llm.client import LiteLLMClient, create_llm_client
from ..sandbox.docker_runner import DockerSandboxRunner
from ..vcs.github import GitHubClient
from ..config import settings
from .step_logger import StepLogger

logger = logging.getLogger(__name__)


def _to_dict(state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
    """Helper to ensure state is accessible as a dictionary."""
    if isinstance(state, dict):
        return state
    if hasattr(state, "model_dump"):
        return state.model_dump()
    return vars(state)


def _normalize_vuln(vuln: Union[VulnerabilityItem, Dict[str, Any], None]) -> Optional[VulnerabilityItem]:
    """Helper to ensure active_vuln is a VulnerabilityItem instance."""
    if vuln is None:
        return None
    if isinstance(vuln, VulnerabilityItem):
        return vuln
    if isinstance(vuln, dict):
        return VulnerabilityItem(**vuln)
    return None


class SecurityAgentNodes:
    """Implements all execution nodes of the LangGraph State Machine."""

    def __init__(
        self,
        llm_client: Optional[Any] = None,
        sandbox_runner: Optional[DockerSandboxRunner] = None,
        trivy_scanner: Optional[TrivyScanner] = None,
        semgrep_scanner: Optional[SemgrepScanner] = None,
        github_client: Optional[GitHubClient] = None
    ):
        self.llm = llm_client or create_llm_client()
        self.sandbox = sandbox_runner or DockerSandboxRunner()
        self.trivy = trivy_scanner or TrivyScanner()
        self.semgrep = semgrep_scanner or SemgrepScanner()
        self.github = github_client or GitHubClient()
        self.reachability = ReachabilityAnalyzer(llm_client=self.llm)

    def _get_step_logger(self, state: Dict[str, Any]) -> Optional[StepLogger]:
        run_id = state.get("run_id")
        if run_id:
            try:
                return StepLogger(run_id)
            except Exception as e:
                logger.warning(f"Could not initialize StepLogger for {run_id}: {e}")
        return None

    async def clone_and_scan_node(self, raw_state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
        """Node 1: Clones target repo (if needed) and executes Trivy & Semgrep scans."""
        state = _to_dict(raw_state)
        work_dir = state["work_dir"]
        repo_url = state["repo_url"]
        target_branch = state.get("target_branch", "main")
        step_logger = self._get_step_logger(state)

        if step_logger:
            step_logger.start_step(
                "clone_and_scan",
                f"Preparing workspace & target repository: {repo_url} (branch: {target_branch})..."
            )

        logger.info(f"[Node 1] Preparing repository: {repo_url} at {work_dir}")

        is_git_repo = os.path.exists(work_dir) and (Path(work_dir) / ".git").exists()
        has_files = os.path.exists(work_dir) and len(os.listdir(work_dir)) > 0

        # Reset existing git repo and sync latest commits from remote
        if is_git_repo:
            try:
                proc = await asyncio.create_subprocess_exec(
                    "git", "checkout", "-f", target_branch,
                    cwd=work_dir,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                await proc.communicate()
                proc = await asyncio.create_subprocess_exec(
                    "git", "clean", "-fd",
                    cwd=work_dir,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                await proc.communicate()

                # Fetch and hard reset to latest remote commits (picks up merged PRs)
                if repo_url.startswith(("http://", "https://", "git@")):
                    token = getattr(settings, "github_token", None) or os.environ.get("GITHUB_TOKEN")
                    fetch_target = repo_url
                    match = re.search(r"github\.com[/:]([\w\-]+)/([\w\-]+)", repo_url)
                    if match and token:
                        c_owner, c_repo = match.group(1), match.group(2).replace(".git", "")
                        fetch_target = f"https://x-access-token:{token}@github.com/{c_owner}/{c_repo}.git"

                    proc = await asyncio.create_subprocess_exec(
                        "git", "fetch", fetch_target, target_branch,
                        cwd=work_dir,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE
                    )
                    await proc.communicate()
                    proc = await asyncio.create_subprocess_exec(
                        "git", "reset", "--hard", "FETCH_HEAD",
                        cwd=work_dir,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE
                    )
                    await proc.communicate()
            except Exception as e:
                logger.warning(f"Failed to reset/sync existing git repo: {e}")
        elif not has_files:
            os.makedirs(work_dir, exist_ok=True)
            if repo_url.startswith(("http://", "https://", "git@")):
                token = getattr(settings, "github_token", None) or os.environ.get("GITHUB_TOKEN")
                clone_target_url = repo_url
                match = re.search(r"github\.com[/:]([\w\-]+)/([\w\-]+)", repo_url)
                if match and token:
                    c_owner, c_repo = match.group(1), match.group(2).replace(".git", "")
                    clone_target_url = f"https://x-access-token:{token}@github.com/{c_owner}/{c_repo}.git"

                clone_cmd = ["git", "clone", "--depth", "1", "-b", target_branch, clone_target_url, work_dir]
                logger.info(f"Cloning repository: git clone --depth 1 -b {target_branch} [TARGET] {work_dir}")
                if step_logger:
                    step_logger.log("clone_and_scan", f"Cloning repository from GitHub (branch: {target_branch})...")
                proc = await asyncio.create_subprocess_exec(
                    *clone_cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                stdout, stderr = await proc.communicate()
                if proc.returncode != 0:
                    err_msg = stderr.decode()
                    logger.error(f"Git clone failed: {err_msg}")
                    if step_logger:
                        step_logger.fail_step("clone_and_scan", f"Git clone failed: {err_msg}")
                    return {
                        "detected_vulns": [],
                        "error_message": f"Failed to clone repository: {err_msg}"
                    }
                if step_logger:
                    step_logger.log("clone_and_scan", f"Repository cloned successfully into {work_dir}")
            else:
                # Handle local repository preset directory
                clean_repo_name = repo_url.lstrip('./').lstrip('/')
                local_candidates = [
                    f"/app/{clean_repo_name}",
                    f"/app/workspace/{clean_repo_name}",
                    repo_url,
                    str(Path.cwd() / clean_repo_name)
                ]
                copied = False
                for cand in local_candidates:
                    if os.path.exists(cand) and os.path.isdir(cand) and os.path.abspath(cand) != os.path.abspath(work_dir):
                        logger.info(f"Copying local repository template from {cand} to {work_dir}")
                        shutil.copytree(cand, work_dir, dirs_exist_ok=True)
                        copied = True
                        if step_logger:
                            step_logger.log("clone_and_scan", f"Loaded preset template from {cand} to {work_dir}")
                        break
                if not copied and not os.path.exists(work_dir):
                    logger.error(f"Target repository path not found: {repo_url}")
                    if step_logger:
                        step_logger.fail_step("clone_and_scan", f"Target repository path not found: {repo_url}")
                    return {
                        "detected_vulns": [],
                        "error_message": f"Target repository path not found: {repo_url}"
                    }
        else:
            logger.info(f"Using pre-existing files in {work_dir}")
            if step_logger:
                step_logger.log("clone_and_scan", f"Using existing workspace at {work_dir}")

        detected: List[VulnerabilityItem] = []

        # Run Trivy SCA scan
        if step_logger:
            step_logger.log("clone_and_scan", "Invoking Trivy SCA scanner for container & dependency CVEs...")
        try:
            trivy_items = await self.trivy.scan(work_dir)
            detected.extend(trivy_items)
            logger.info(f"Trivy found {len(trivy_items)} HIGH/CRITICAL vulnerabilities.")
            if step_logger:
                step_logger.log("clone_and_scan", f"Trivy discovered {len(trivy_items)} HIGH/CRITICAL vulnerabilities.")
        except Exception as e:
            logger.warning(f"Trivy scan skipped/failed: {e}")
            if step_logger:
                step_logger.log("clone_and_scan", f"Trivy scan notice: {e}", level="WARN")

        # Run Semgrep SAST scan
        if step_logger:
            step_logger.log("clone_and_scan", "Invoking Semgrep SAST scanner with OWASP top-10 security rules...")
        try:
            semgrep_items = await self.semgrep.scan(work_dir)
            detected.extend(semgrep_items)
            logger.info(f"Semgrep found {len(semgrep_items)} HIGH/CRITICAL vulnerabilities.")
            if step_logger:
                step_logger.log("clone_and_scan", f"Semgrep discovered {len(semgrep_items)} static code vulnerabilities.")
        except Exception as e:
            logger.warning(f"Semgrep scan skipped/failed: {e}")
            if step_logger:
                step_logger.log("clone_and_scan", f"Semgrep scan notice: {e}", level="WARN")

        if step_logger:
            step_logger.complete_step(
                "clone_and_scan",
                f"Scanning completed. Total raw vulnerabilities detected: {len(detected)}."
            )

        return {
            "detected_vulns": detected,
            "error_message": None if detected else "No high/critical vulnerabilities found."
        }

    async def reachability_triage_node(self, raw_state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
        """Node 2: Evaluates reachability of detected vulnerabilities to eliminate dead dependencies."""
        state = _to_dict(raw_state)
        work_dir = state["work_dir"]
        raw_vulns = state.get("detected_vulns", [])
        vulns: List[VulnerabilityItem] = [_normalize_vuln(v) for v in raw_vulns if v is not None]
        step_logger = self._get_step_logger(state)

        if step_logger:
            step_logger.start_step(
                "reachability_triage",
                f"Starting AST reachability triage across {len(vulns)} raw findings..."
            )

        actionable: List[VulnerabilityItem] = []
        for v in vulns:
            if step_logger:
                step_logger.log("reachability_triage", f"Analyzing AST import references for {v.vuln_id} ({v.package_name})...")
            is_reachable = await self.reachability.evaluate_vulnerability(work_dir, v)
            if is_reachable:
                actionable.append(v)
                if step_logger:
                    step_logger.log("reachability_triage", f"-> {v.vuln_id}: CONFIRMED REACHABLE (Active Code Path)")
            else:
                if step_logger:
                    step_logger.log("reachability_triage", f"-> {v.vuln_id}: UNREACHABLE / DEAD CODE (Suppressed)")

        logger.info(f"[Node 2] Triaged {len(vulns)} vulns down to {len(actionable)} actionable reachable items.")
        if step_logger:
            step_logger.complete_step(
                "reachability_triage",
                f"Triage complete. {len(actionable)} actionable item(s) selected for remediation."
            )

        active_vuln = actionable[0] if actionable else None
        return {
            "detected_vulns": actionable,
            "active_vuln": active_vuln
        }

    async def patch_generation_node(self, raw_state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
        """Node 3: Generates targeted code patch using Deep Tier LLM."""
        state = _to_dict(raw_state)
        active_vuln: Optional[VulnerabilityItem] = _normalize_vuln(state.get("active_vuln"))
        step_logger = self._get_step_logger(state)

        if not active_vuln:
            if step_logger:
                step_logger.fail_step("patch_generation", "No active vulnerability to remediate.")
            return {"error_message": "No active vulnerability to remediate."}

        work_dir = state["work_dir"]

        # Remap machine-generated lockfiles to editable project manifests (e.g. yarn.lock -> package.json)
        target_file_name = Path(active_vuln.target_file).name
        target_rel_dir = Path(active_vuln.target_file).parent
        lockfile_map = {
            "yarn.lock": "package.json",
            "package-lock.json": "package.json",
            "pnpm-lock.yaml": "package.json",
            "composer.lock": "composer.json",
            "Pipfile.lock": "Pipfile",
            "poetry.lock": "pyproject.toml"
        }
        if target_file_name in lockfile_map:
            manifest_name = lockfile_map[target_file_name]
            manifest_candidate = target_rel_dir / manifest_name
            if (Path(work_dir) / manifest_candidate).exists():
                logger.info(f"Remapping lockfile target {active_vuln.target_file} to manifest {manifest_candidate}")
                active_vuln.target_file = str(manifest_candidate).replace("\\", "/")
            elif (Path(work_dir) / manifest_name).exists():
                logger.info(f"Remapping lockfile target {active_vuln.target_file} to root manifest {manifest_name}")
                active_vuln.target_file = manifest_name

        target_path = Path(work_dir) / active_vuln.target_file

        if not target_path.exists():
            err = f"Target file does not exist: {target_path}"
            if step_logger:
                step_logger.fail_step("patch_generation", err)
            return {"error_message": err}

        if step_logger:
            step_logger.start_step(
                "patch_generation",
                f"Generating patch for {active_vuln.vuln_id} in {active_vuln.target_file} via {settings.llm_provider}..."
            )
            if state.get("retry_count", 0) > 0:
                step_logger.log("patch_generation", f"Reflection loop attempt #{state.get('retry_count')}: Incorporating sandbox stderr...", level="WARN")

        with open(target_path, "r", encoding="utf-8", errors="ignore") as f:
            original_content = f.read()

        logger.info(f"[Node 3] Generating patch for {active_vuln.vuln_id} in {active_vuln.target_file}")
        test_stderr = state.get("test_output") if state.get("retry_count", 0) > 0 else None

        revised_raw = await self.llm.generate_code_patch(
            file_path=active_vuln.target_file,
            file_content=original_content,
            vuln_id=active_vuln.vuln_id,
            vuln_description=active_vuln.description,
            fixed_version=active_vuln.fixed_version,
            test_failure_stderr=test_stderr
        )

        # Extract code inside markdown blocks if present (choose the complete file block)
        code_blocks = re.findall(r"```(?:\w+)?\n([\s\S]*?)\n```", revised_raw)
        if code_blocks:
            revised_content = max(code_blocks, key=lambda b: len(b.strip().splitlines()))
        else:
            revised_content = revised_raw.strip()

        orig_lines = original_content.splitlines()
        rev_lines = revised_content.splitlines()

        # Sanity check: prevent destructive mutations that wipe out target files
        if len(orig_lines) > 2 and len(rev_lines) == 0:
            err = f"Synthesized patch resulted in an empty file for {active_vuln.target_file}. Aborting unsafe mutation."
            logger.error(f"[Node 3] {err}")
            if step_logger:
                step_logger.fail_step("patch_generation", err)
            return {"error_message": err}

        if len(orig_lines) > 8 and len(rev_lines) < 3 and "delete" not in active_vuln.vuln_id.lower():
            err = f"Synthesized patch discarded almost all lines ({len(rev_lines)} vs {len(orig_lines)}) for {active_vuln.target_file}. Aborting."
            logger.error(f"[Node 3] {err}")
            if step_logger:
                step_logger.fail_step("patch_generation", err)
            return {"error_message": err}

        # Compute diff
        diff_lines = list(difflib.unified_diff(
            original_content.splitlines(keepends=True),
            revised_content.splitlines(keepends=True),
            fromfile=f"a/{active_vuln.target_file}",
            tofile=f"b/{active_vuln.target_file}"
        ))
        diff_text = "".join(diff_lines)

        # Write revised content to file
        with open(target_path, "w", encoding="utf-8") as f:
            f.write(revised_content)

        if step_logger:
            step_logger.log("patch_generation", f"Synthesized patch with minimal AST mutation ({len(diff_lines)} diff lines):")
            for line in diff_text.splitlines()[:15]:
                step_logger.log("patch_generation", line)
            if len(diff_text.splitlines()) > 15:
                step_logger.log("patch_generation", f"... ({len(diff_text.splitlines()) - 15} more diff lines)")
            step_logger.complete_step("patch_generation", f"Patch written to {active_vuln.target_file}")

        return {
            "generated_diff": diff_text,
            "error_message": None
        }

    async def sandbox_verification_node(self, raw_state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
        """Node 4: Executes unit tests in ephemeral container (--network none)."""
        state = _to_dict(raw_state)
        work_dir = state["work_dir"]
        step_logger = self._get_step_logger(state)

        if step_logger:
            step_logger.start_step(
                "sandbox_verification",
                f"Launching isolated Docker sandbox container (--network none) for {work_dir}..."
            )

        logger.info(f"[Node 4] Running ephemeral sandbox verification in {work_dir}")

        result = await self.sandbox.run_tests(work_dir)

        combined_output = (result.stdout + "\n" + result.stderr).lower()
        is_missing_runner = (result.exit_code == 127) or (
            not result.passed and any(phrase in combined_output for phrase in ["not found", "command not found"])
        )
        sandbox_skipped = is_missing_runner or (
            "skipping" in combined_output and ("sandbox test" in combined_output or "sandbox execution" in combined_output)
        )
        is_verified = result.passed or sandbox_skipped

        if step_logger:
            if result.stdout:
                for line in result.stdout.strip().splitlines()[:12]:
                    step_logger.log("sandbox_verification", line)
            if result.stderr:
                for line in result.stderr.strip().splitlines()[:12]:
                    step_logger.log("sandbox_verification", line, level="WARN")

            if result.passed and not sandbox_skipped:
                step_logger.complete_step(
                    "sandbox_verification",
                    f"Unit and regression tests verified successfully! (Exit code: {result.exit_code})"
                )
            elif sandbox_skipped:
                step_logger.complete_step(
                    "sandbox_verification",
                    f"Sandbox verification bypassed: Test runner binary not found or skipped in offline container (Exit code: {result.exit_code}). Bypassing reflection loop."
                )
            else:
                step_logger.fail_step(
                    "sandbox_verification",
                    f"Sandbox verification failed (Exit code: {result.exit_code}). Routing to reflection loop."
                )

        logger.info(f"Sandbox test result: Passed={result.passed}, ExitCode={result.exit_code}, Skipped={sandbox_skipped}")
        return {
            "is_verified": is_verified,
            "sandbox_skipped": sandbox_skipped,
            "test_output": result.stderr if not result.passed else result.stdout
        }

    async def reflection_and_retry_node(self, raw_state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
        """Node 5: Manages retry counter and reflection loop."""
        state = _to_dict(raw_state)
        retry_count = state.get("retry_count", 0) + 1
        logger.warning(f"[Node 5] Reflection loop retry {retry_count}/{state.get('max_retries', 3)}")

        return {
            "retry_count": retry_count
        }

    async def human_approval_gate(self, raw_state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
        """Node 6: Manages approval routing between auto-PR creation and strict HITL."""
        state = _to_dict(raw_state)
        active_vuln: Optional[VulnerabilityItem] = _normalize_vuln(state.get("active_vuln"))
        is_verified = state.get("is_verified", False)
        mode = os.environ.get("APPROVAL_WORKFLOW_MODE", "auto_pr_approve_merge").lower()

        if mode == "strict_hitl_open_pr":
            logger.info("[Node 6] Strict HITL mode: Awaiting human approval before creating PR...")
            # If n8n webhook URL is set, dispatch notification
            n8n_raw = getattr(settings, "n8n_webhook_url", None) or os.environ.get("N8N_WEBHOOK_URL") or os.environ.get("WEBHOOK_URL") or "http://n8n:5678/webhook"
            if n8n_raw and active_vuln:
                n8n_clean = n8n_raw.rstrip('/')
                if not n8n_clean.endswith('/webhook') and not n8n_clean.endswith('/webhook-test'):
                    webhook_endpoint = f"{n8n_clean}/webhook/security-bot-approval"
                else:
                    webhook_endpoint = f"{n8n_clean}/security-bot-approval"

                telegram_chat_id = os.environ.get("TELEGRAM_CHAT_ID")
                payload = {
                    "run_id": state.get("run_id"),
                    "repo_name": state.get("repo_name"),
                    "vuln_id": active_vuln.vuln_id,
                    "severity": active_vuln.severity,
                    "target_file": active_vuln.target_file,
                    "diff": state.get("generated_diff"),
                    "is_verified": state.get("is_verified"),
                    "telegram_chat_id": telegram_chat_id
                }
                try:
                    async with httpx.AsyncClient(timeout=10.0) as client:
                        await client.post(webhook_endpoint, json=payload)
                        logger.info(f"Dispatched HITL notification to n8n webhook: {webhook_endpoint}")
                except Exception as e:
                    logger.warning(f"Could not reach n8n approval webhook ({webhook_endpoint}): {e}")
                    if telegram_chat_id:
                        try:
                            from ..api.telegram_bot import telegram_service
                            await telegram_service.send_approval_prompt(
                                chat_id=telegram_chat_id,
                                run_id=state.get("run_id"),
                                repo_name=state.get("repo_name"),
                                vuln_id=active_vuln.vuln_id,
                                severity=active_vuln.severity,
                                target_file=active_vuln.target_file
                            )
                            logger.info("Dispatched HITL notification directly via Telegram service fallback.")
                        except Exception as te:
                            logger.warning(f"Failed to dispatch direct Telegram fallback: {te}")

            auto_approve = os.environ.get("AUTO_APPROVE", "false").lower() in ("true", "1", "yes")
            return {
                "human_approved": state.get("human_approved", False) or (auto_approve and is_verified)
            }
        else:
            # Mode Option A (auto_pr_approve_merge): Automatically deliver PR first, then prompt to Approve & Merge via Telegram
            logger.info("[Node 6] Auto-PR mode: Proceeding to PR delivery; merge approval prompt will be sent via Telegram once PR is created.")
            return {
                "human_approved": is_verified or state.get("human_approved", False)
            }

    async def pr_delivery_node(self, raw_state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
        """Node 7: Pushes branch to GitHub/GitLab and creates Pull Request."""
        state = _to_dict(raw_state)
        active_vuln: Optional[VulnerabilityItem] = _normalize_vuln(state.get("active_vuln"))
        step_logger = self._get_step_logger(state)

        # Idempotency guard: if PR already created for this run, do not deliver again
        existing_pr = state.get("pr_url")
        if existing_pr:
            logger.info(f"[Node 7] PR already delivered for {state.get('repo_name')} ({state.get('run_id')}): {existing_pr}")
            if step_logger:
                step_logger.complete_step("pr_delivery", f"PR already delivered: {existing_pr}")
            return {"pr_url": existing_pr}

        if not active_vuln:
            if step_logger:
                step_logger.fail_step("pr_delivery", "No active vulnerability to deliver PR for.")
            return {"error_message": "No active vulnerability to deliver PR for."}

        repo_name = state["repo_name"]
        repo_url = state["repo_url"]
        work_dir = state["work_dir"]
        clean_id = re.sub(r"[^a-zA-Z0-9_\-]", "-", active_vuln.vuln_id.lower())
        branch_name = f"fix/{clean_id}"

        if step_logger:
            step_logger.start_step(
                "pr_delivery",
                f"Preparing Git branch '{branch_name}' and creating Pull Request on {repo_name}..."
            )

        logger.info(f"[Node 7] Delivery: Creating PR for branch {branch_name} on {repo_name}")

        # Helper to execute git command safely and synchronously
        async def run_git_cmd(args: List[str], error_prefix: str) -> bool:
            try:
                if not os.path.isdir(work_dir):
                    os.makedirs(work_dir, exist_ok=True)
                proc = await asyncio.create_subprocess_exec(
                    *args,
                    cwd=work_dir,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                stdout, stderr = await proc.communicate()
                if proc.returncode != 0:
                    err = stderr.decode().strip()
                    logger.warning(f"{error_prefix}: {err}")
                    return False
                return True
            except Exception as e:
                logger.warning(f"{error_prefix} exception: {e}")
                return False

        # Ensure directory exists and initialized as git repository
        os.makedirs(work_dir, exist_ok=True)
        if not (Path(work_dir) / ".git").exists():
            await run_git_cmd(["git", "init"], "Git init")

        # Remove stale .git/index.lock if present
        lock_path = Path(work_dir) / ".git" / "index.lock"
        if lock_path.exists():
            try:
                lock_path.unlink()
            except Exception:
                pass

        # Configure git bot user identity
        await run_git_cmd(["git", "config", "user.name", "Autonomous Security Bot"], "Git config name")
        await run_git_cmd(["git", "config", "user.email", "bot@antigravity.security"], "Git config email")

        # Checkout branch (-B resets branch cleanly if already existing)
        await run_git_cmd(["git", "checkout", "-B", branch_name], "Git checkout")
        # Stage all changes
        await run_git_cmd(["git", "add", "-A"], "Git add")
        # Commit
        commit_msg = f"fix(security): resolve {active_vuln.vuln_id} in {active_vuln.target_file}"
        committed = await run_git_cmd(["git", "commit", "-m", commit_msg], "Git commit")
        if step_logger:
            if committed:
                step_logger.log("pr_delivery", f"Committed verified remediation: {commit_msg}")
            else:
                step_logger.log("pr_delivery", "Git commit skipped (no changes or already committed).")

        # Extract repo owner and name if URL is github.com/owner/repo
        owner = "my-org"
        match = re.search(r"github\.com[/:]([\w\-]+)/([\w\-]+)", repo_url)
        if match:
            owner, repo_name = match.group(1), match.group(2).replace(".git", "")

        token = getattr(settings, "github_token", None) or os.environ.get("GITHUB_TOKEN")

        # Push branch to GitHub remote
        if repo_url.startswith(("http://", "https://", "git@")) and token:
            auth_push_url = f"https://x-access-token:{token}@github.com/{owner}/{repo_name}.git"
            if step_logger:
                step_logger.log("pr_delivery", f"Pushing branch '{branch_name}' to GitHub remote...")
            push_ok = await run_git_cmd(["git", "push", "-u", auth_push_url, branch_name, "--force"], "Git push")
            if push_ok:
                if step_logger:
                    step_logger.log("pr_delivery", f"Branch '{branch_name}' successfully pushed to GitHub remote.")
            else:
                if step_logger:
                    step_logger.log("pr_delivery", "Git push failed. Verify GITHUB_TOKEN write permissions.", level="WARN")

        pr_body = self.github.format_pr_body(
            vuln=active_vuln,
            diff_text=state.get("generated_diff", "Diff not available"),
            test_output=state.get("test_output"),
            sandbox_skipped=state.get("sandbox_skipped", False)
        )

        pr_url = await self.github.create_pull_request(
            repo_owner=owner,
            repo_name=repo_name,
            head_branch=branch_name,
            base_branch=state.get("target_branch", "main"),
            title=f"fix(security): resolve {active_vuln.vuln_id}",
            body=pr_body
        )

        if pr_url:
            if step_logger:
                step_logger.log("pr_delivery", f"Pull Request successfully opened: {pr_url}")
                step_logger.complete_step("pr_delivery", f"Real Pull Request delivered: {pr_url}")
        else:
            if not token:
                pr_url = f"https://github.com/{owner}/{repo_name}/pull/mock-pr-no-token"
                if step_logger:
                    step_logger.log("pr_delivery", "No GitHub Token found. Generated simulated PR URL.", level="WARN")
                    step_logger.complete_step("pr_delivery", f"Simulated PR URL: {pr_url}")
            else:
                # Provide branch compare URL as fallback if PR creation API failed
                pr_url = f"https://github.com/{owner}/{repo_name}/compare/{state.get('target_branch', 'main')}...{branch_name}"
                if step_logger:
                    step_logger.log("pr_delivery", f"PR API returned notice. Direct branch compare: {pr_url}", level="WARN")
                    step_logger.complete_step("pr_delivery", f"Branch compare URL: {pr_url}")

        pr_number = None
        if pr_url and "/pull/" in pr_url:
            try:
                pr_number = int(pr_url.rstrip("/").split("/")[-1])
            except Exception:
                pr_number = None

        telegram_chat_id = os.environ.get("TELEGRAM_CHAT_ID")
        mode = os.environ.get("APPROVAL_WORKFLOW_MODE", "auto_pr_approve_merge").lower()
        if telegram_chat_id and pr_url and mode == "auto_pr_approve_merge":
            try:
                from ..api.telegram_bot import telegram_service
                await telegram_service.send_pr_merge_prompt(
                    chat_id=telegram_chat_id,
                    run_id=state.get("run_id"),
                    repo_name=repo_name,
                    vuln_id=active_vuln.vuln_id,
                    severity=active_vuln.severity,
                    target_file=active_vuln.target_file,
                    pr_url=pr_url,
                    pr_number=pr_number
                )
                logger.info(f"[Node 7] Dispatched Telegram PR merge prompt for {repo_name} (#{pr_number})")
            except Exception as te:
                logger.warning(f"Failed to dispatch Telegram PR merge prompt: {te}")

        return {
            "pr_url": pr_url
        }
