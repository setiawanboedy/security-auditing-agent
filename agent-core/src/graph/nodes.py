import base64
import os
import re
import difflib
import logging
import asyncio
import shutil
import httpx
from pathlib import Path
from typing import Dict, Any, List, Optional, Union

from ..schemas.state import (
    PoCVerificationResult,
    ScannerSource,
    SecurityAgentState,
    VulnerabilityItem,
)
from ..scanners.trivy import TrivyScanner
from ..scanners.semgrep import SemgrepScanner
from ..triage.reachability import ReachabilityAnalyzer
from ..llm.client import LiteLLMClient, create_llm_client
from ..llm.telemetry import llm_trace_context
from ..sandbox.docker_runner import DockerSandboxRunner
from ..vcs.github import GitHubClient
from ..config import settings
from .step_logger import StepLogger

logger = logging.getLogger(__name__)


def _scrub_secrets(text: str, extra_secrets: Optional[List[Optional[str]]] = None) -> str:
    """Redact credentials/tokens from subprocess stderr and logs before persisting or displaying."""
    if not text:
        return text
    redacted = text
    for secret in (extra_secrets or []):
        if secret and len(secret) >= 6:
            redacted = redacted.replace(secret, "[REDACTED]")
    redacted = re.sub(r"x-access-token:[^@\s]+@", "x-access-token:[REDACTED]@", redacted)
    redacted = re.sub(r"https?://[^:@\s]+:[^@\s]+@", "https://[REDACTED]@", redacted)
    redacted = re.sub(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{10,}\b", "[REDACTED]", redacted)
    redacted = re.sub(r"\bgithub_pat_[A-Za-z0-9_]{10,}\b", "[REDACTED]", redacted)
    return redacted


def _build_git_env(token: Optional[str] = None) -> Dict[str, str]:
    """Pass GitHub credentials via GIT_CONFIG_* env vars so tokens never appear in CLI args or stderr URLs."""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    if token:
        basic = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
        env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {basic}"
    return env


def _resolve_safe_target_path(work_dir: str, rel_path: str) -> Optional[Path]:
    """Ensure a relative finding path resolves strictly within work_dir (blocks path traversal)."""
    try:
        base = Path(work_dir).resolve()
        candidate = (base / rel_path).resolve()
        if candidate.is_relative_to(base):
            return candidate
    except Exception:
        return None
    return None


async def _exec_git(
    args: List[str],
    cwd: Optional[str] = None,
    token: Optional[str] = None,
    timeout: Optional[int] = None,
) -> tuple[int, str, str]:
    """Execute a git command with bounded timeout and scrubbed output."""
    proc = await asyncio.create_subprocess_exec(
        *args,
        cwd=cwd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_build_git_env(token=token),
    )
    effective_timeout = timeout or settings.git_timeout_seconds
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=effective_timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        return 124, "", f"Git command timed out after {effective_timeout}s"
    except asyncio.CancelledError:
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        raise

    stdout = _scrub_secrets(stdout_b.decode(errors="replace"), [token])
    stderr = _scrub_secrets(stderr_b.decode(errors="replace"), [token])
    return (proc.returncode if proc.returncode is not None else 0), stdout, stderr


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
                await _exec_git(["git", "checkout", "-f", target_branch], cwd=work_dir)
                await _exec_git(["git", "clean", "-fd"], cwd=work_dir)

                # Fetch and hard reset to latest remote commits (picks up merged PRs)
                if repo_url.startswith(("http://", "https://", "git@")):
                    token = getattr(settings, "github_token", None) or os.environ.get("GITHUB_TOKEN")
                    fetch_target = repo_url
                    match = re.search(r"github\.com[/:]([\w\-]+)/([\w\-]+)", repo_url)
                    if match:
                        c_owner, c_repo = match.group(1), match.group(2).replace(".git", "")
                        fetch_target = f"https://github.com/{c_owner}/{c_repo}.git"

                    await _exec_git(["git", "fetch", fetch_target, target_branch], cwd=work_dir, token=token)
                    await _exec_git(["git", "reset", "--hard", "FETCH_HEAD"], cwd=work_dir)
            except Exception as e:
                logger.warning(f"Failed to reset/sync existing git repo: {_scrub_secrets(str(e))}")
        elif not has_files:
            os.makedirs(work_dir, exist_ok=True)
            if repo_url.startswith(("http://", "https://", "git@")):
                token = getattr(settings, "github_token", None) or os.environ.get("GITHUB_TOKEN")
                clone_target_url = repo_url
                match = re.search(r"github\.com[/:]([\w\-]+)/([\w\-]+)", repo_url)
                if match:
                    c_owner, c_repo = match.group(1), match.group(2).replace(".git", "")
                    clone_target_url = f"https://github.com/{c_owner}/{c_repo}.git"

                clone_cmd = ["git", "clone", "--depth", "1", "-b", target_branch, clone_target_url, work_dir]
                logger.info(f"Cloning repository: git clone --depth 1 -b {target_branch} [TARGET] {work_dir}")
                if step_logger:
                    step_logger.log("clone_and_scan", f"Cloning repository from GitHub (branch: {target_branch})...")
                rc, _, err_msg = await _exec_git(clone_cmd, token=token)
                if rc != 0:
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
                # Handle local repository preset directory (strictly bounded within allowed roots)
                clean_repo_name = repo_url.lstrip("./").lstrip("/")
                allowed_roots = [
                    Path("/app").resolve(),
                    Path(settings.workspace_path).resolve(),
                    Path.cwd().resolve(),
                ]
                local_candidates = [
                    Path("/app") / clean_repo_name,
                    Path(settings.workspace_path) / clean_repo_name,
                    Path.cwd() / clean_repo_name,
                ]
                copied = False
                for cand_path in local_candidates:
                    try:
                        resolved_cand = cand_path.resolve()
                    except Exception:
                        continue
                    if not any(resolved_cand.is_relative_to(root) for root in allowed_roots):
                        continue
                    if resolved_cand.exists() and resolved_cand.is_dir() and resolved_cand != Path(work_dir).resolve():
                        logger.info(f"Copying local repository template from {resolved_cand} to {work_dir}")
                        shutil.copytree(resolved_cand, work_dir, dirs_exist_ok=True)
                        copied = True
                        if step_logger:
                            step_logger.log("clone_and_scan", f"Loaded preset template from {resolved_cand} to {work_dir}")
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
            with llm_trace_context(
                run_id=state.get("run_id"),
                repo_name=state.get("repo_name"),
                node_name="reachability_triage",
                vuln_id=v.vuln_id,
            ):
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

    @staticmethod
    def _highest_severity(vulns: List[VulnerabilityItem]) -> str:
        """Return highest severity label present across a batch of vulnerabilities."""
        rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
        if not vulns:
            return "UNKNOWN"
        return max(vulns, key=lambda v: rank.get((v.severity or "").upper(), 0)).severity

    @staticmethod
    def _resolve_target_file(work_dir: str, vuln: VulnerabilityItem) -> str:
        """Remap machine-generated lockfiles to editable project manifests when present."""
        target_file_name = Path(vuln.target_file).name
        target_rel_dir = Path(vuln.target_file).parent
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
                logger.info(f"Remapping lockfile target {vuln.target_file} to manifest {manifest_candidate}")
                vuln.target_file = str(manifest_candidate).replace("\\", "/")
            elif (Path(work_dir) / manifest_name).exists():
                logger.info(f"Remapping lockfile target {vuln.target_file} to root manifest {manifest_name}")
                vuln.target_file = manifest_name
        return vuln.target_file

    @staticmethod
    def _extract_and_validate_patch(
        revised_raw: str,
        original_content: str,
        vuln: VulnerabilityItem
    ) -> tuple[Optional[str], Optional[str]]:
        """Extract code block from LLM output and run sanity checks against destructive edits."""
        code_blocks = re.findall(r"```(?:\w+)?\n([\s\S]*?)\n```", revised_raw)
        if code_blocks:
            revised_content = max(code_blocks, key=lambda b: len(b.strip().splitlines()))
        else:
            revised_content = revised_raw.strip()

        orig_lines = original_content.splitlines()
        rev_lines = revised_content.splitlines()

        if len(orig_lines) > 2 and len(rev_lines) == 0:
            return None, f"Synthesized patch resulted in an empty file for {vuln.target_file}. Aborting unsafe mutation."

        if "FILE CONTENT TRUNCATED DUE TO SIZE LIMIT" in revised_content:
            return None, f"Synthesized patch contained truncation marker for {vuln.target_file}. Aborting unsafe mutation."

        if len(orig_lines) > 8 and len(rev_lines) < 3 and "delete" not in vuln.vuln_id.lower():
            return None, f"Synthesized patch discarded almost all lines ({len(rev_lines)} vs {len(orig_lines)}) for {vuln.target_file}. Aborting."

        if len(orig_lines) > 20 and len(rev_lines) < int(len(orig_lines) * 0.4) and "delete" not in vuln.vuln_id.lower():
            return None, f"Synthesized patch unexpectedly shrank {vuln.target_file} ({len(rev_lines)} vs {len(orig_lines)} lines). Aborting."

        return revised_content, None

    async def patch_generation_node(self, raw_state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
        """Node 3: Generates targeted code patches for all actionable vulnerabilities (bundled remediation)."""
        state = _to_dict(raw_state)
        active_vuln: Optional[VulnerabilityItem] = _normalize_vuln(state.get("active_vuln"))
        step_logger = self._get_step_logger(state)
        work_dir = state["work_dir"]

        # Build deduplicated candidate list from detected_vulns, falling back to active_vuln
        raw_list = state.get("detected_vulns") or []
        candidates_raw = [_normalize_vuln(v) for v in raw_list if v is not None]
        if not candidates_raw and active_vuln:
            candidates_raw = [active_vuln]

        if not candidates_raw:
            if step_logger:
                step_logger.fail_step("patch_generation", "No active vulnerability to remediate.")
            return {"error_message": "No active vulnerability to remediate."}

        # Deduplicate identical findings and cap batch size for operational safety
        seen_keys = set()
        candidates: List[VulnerabilityItem] = []
        for item in candidates_raw:
            self._resolve_target_file(work_dir, item)
            dedup_key = (item.vuln_id, item.target_file, item.package_name or "")
            if dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                candidates.append(item)

        max_batch = getattr(settings, "max_bundled_vulns", 10)
        if len(candidates) > max_batch:
            logger.info(f"[Node 3] Capping bundled remediation batch from {len(candidates)} to {max_batch} items.")
            candidates = candidates[:max_batch]

        # On reflection retries, reset working tree first if git repo exists so broken partial edits do not stack
        retry_count = state.get("retry_count", 0)
        if retry_count > 0 and (Path(work_dir) / ".git").exists():
            try:
                proc = await asyncio.create_subprocess_exec(
                    "git", "checkout", "--", ".",
                    cwd=work_dir,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                await proc.communicate()
            except Exception as e:
                logger.warning(f"Failed to clean working tree before reflection retry: {e}")

        if step_logger:
            batch_desc = (
                f"Generating bundled patches for {len(candidates)} actionable item(s) via {settings.llm_provider}..."
                if len(candidates) > 1
                else f"Generating patch for {candidates[0].vuln_id} in {candidates[0].target_file} via {settings.llm_provider}..."
            )
            step_logger.start_step("patch_generation", batch_desc)
            if retry_count > 0:
                step_logger.log("patch_generation", f"Reflection loop attempt #{retry_count}: Incorporating sandbox stderr...", level="WARN")

        test_stderr = state.get("test_output") if retry_count > 0 else None
        initial_contents: Dict[str, str] = {}
        pre_patch_files: Dict[str, str] = dict(state.get("pre_patch_files") or {})
        remediated: List[VulnerabilityItem] = []
        last_error: Optional[str] = None

        for idx, vuln in enumerate(candidates, start=1):
            rel_path = vuln.target_file
            target_path = _resolve_safe_target_path(work_dir, rel_path)
            if target_path is None:
                last_error = f"Refused unsafe target_file path outside work_dir: {rel_path}"
                logger.warning(f"[Node 3] Skipping {vuln.vuln_id}: {last_error}")
                if step_logger:
                    step_logger.log("patch_generation", f"[{idx}/{len(candidates)}] Skipped {vuln.vuln_id}: {last_error}", level="WARN")
                continue
            if not target_path.exists():
                last_error = f"Target file does not exist: {target_path}"
                logger.warning(f"[Node 3] Skipping {vuln.vuln_id}: {last_error}")
                if step_logger:
                    step_logger.log("patch_generation", f"[{idx}/{len(candidates)}] Skipped {vuln.vuln_id}: {last_error}", level="WARN")
                continue

            # Always read latest disk content so multiple fixes to the same manifest/file stack cleanly
            with open(target_path, "r", encoding="utf-8", errors="ignore") as f:
                current_content = f.read()

            if rel_path not in initial_contents:
                initial_contents[rel_path] = current_content
            pre_patch_files.setdefault(rel_path, current_content)

            logger.info(f"[Node 3] [{idx}/{len(candidates)}] Generating patch for {vuln.vuln_id} in {rel_path}")
            if step_logger and len(candidates) > 1:
                step_logger.log("patch_generation", f"[{idx}/{len(candidates)}] Remediating {vuln.vuln_id} in {rel_path}...")

            try:
                with llm_trace_context(
                    run_id=state.get("run_id"),
                    repo_name=state.get("repo_name"),
                    node_name="patch_generation",
                    vuln_id=vuln.vuln_id,
                ):
                    revised_raw = await self.llm.generate_code_patch(
                        file_path=rel_path,
                        file_content=current_content,
                        vuln_id=vuln.vuln_id,
                        vuln_description=vuln.description,
                        fixed_version=vuln.fixed_version,
                        test_failure_stderr=test_stderr
                    )
            except ValueError as ve:
                last_error = str(ve)
                logger.warning(f"[Node 3] Skipping {vuln.vuln_id}: {last_error}")
                if step_logger:
                    step_logger.log("patch_generation", f"[{idx}/{len(candidates)}] Skipped {vuln.vuln_id}: {last_error}", level="WARN")
                continue

            revised_content, patch_err = self._extract_and_validate_patch(revised_raw, current_content, vuln)
            if patch_err or revised_content is None:
                last_error = patch_err or f"Invalid patch output for {vuln.vuln_id}"
                logger.error(f"[Node 3] {last_error}")
                if step_logger:
                    step_logger.log("patch_generation", f"[{idx}/{len(candidates)}] {last_error}", level="WARN")
                continue

            with open(target_path, "w", encoding="utf-8") as f:
                f.write(revised_content)
            remediated.append(vuln)

        if not remediated:
            err = last_error or "Failed to generate any valid patches."
            if step_logger:
                step_logger.fail_step("patch_generation", err)
            return {"error_message": err, "remediated_vulns": []}

        # Compute cumulative unified diff across all touched files
        combined_diffs: List[str] = []
        for rel_path, orig_text in initial_contents.items():
            final_text = (Path(work_dir) / rel_path).read_text(encoding="utf-8", errors="ignore")
            file_diff = "".join(difflib.unified_diff(
                orig_text.splitlines(keepends=True),
                final_text.splitlines(keepends=True),
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}"
            ))
            if file_diff:
                combined_diffs.append(file_diff)

        diff_text = "\n".join(combined_diffs)
        diff_lines = diff_text.splitlines()

        if step_logger:
            step_logger.log("patch_generation", f"Synthesized bundled patch ({len(remediated)}/{len(candidates)} items, {len(diff_lines)} diff lines):")
            for line in diff_lines[:15]:
                step_logger.log("patch_generation", line)
            if len(diff_lines) > 15:
                step_logger.log("patch_generation", f"... ({len(diff_lines) - 15} more diff lines)")
            touched_summary = ", ".join(sorted({v.target_file for v in remediated}))
            step_logger.complete_step("patch_generation", f"Patches written to {touched_summary}")

        return {
            "generated_diff": diff_text,
            "remediated_vulns": remediated,
            "pre_patch_files": pre_patch_files,
            "active_vuln": remediated[0],
            "error_message": None
        }

    @staticmethod
    def _extract_code_block(raw_text: str) -> str:
        """Extract runnable code from the largest fenced block (or raw text if unfenced)."""
        text = (raw_text or "").strip()
        if not text:
            return ""
        fenced = re.findall(r"```[a-zA-Z0-9_.\-]*\s*\n(.*?)```", text, re.DOTALL)
        if fenced:
            return max(fenced, key=len).strip()
        return text

    async def _run_sast_adversarial_poc_gate(
        self,
        state: Dict[str, Any],
        remediated_vulns: List[VulnerabilityItem],
        step_logger: Optional[StepLogger],
    ) -> PoCVerificationResult:
        """Smart Hybrid PoC gate: Red-to-Green verification for SAST; not_applicable for pure SCA."""
        sast_vulns = [v for v in remediated_vulns if v.source == ScannerSource.SEMGREP.value]
        if not sast_vulns:
            return PoCVerificationResult(
                status="not_applicable",
                summary="SCA dependency fix verified via Two-Stage Sandbox & manifest check.",
            )

        pre_patch_files: Dict[str, str] = dict(state.get("pre_patch_files") or {})
        work_dir = state["work_dir"]

        target_vuln: Optional[VulnerabilityItem] = None
        runtime_info = None
        for v in sast_vulns:
            rt = DockerSandboxRunner.detect_poc_runtime(v.target_file)
            if rt and v.target_file in pre_patch_files:
                target_vuln = v
                runtime_info = rt
                break

        if not target_vuln or not runtime_info:
            primary = sast_vulns[0]
            return PoCVerificationResult(
                status="skipped",
                target_vuln_id=primary.vuln_id,
                target_file=primary.target_file,
                summary="Adversarial PoC skipped (unsupported file extension or missing pre-patch snapshot).",
            )

        if not hasattr(self.llm, "generate_adversarial_poc") or not hasattr(self.sandbox, "run_adversarial_poc"):
            return PoCVerificationResult(
                status="skipped",
                target_vuln_id=target_vuln.vuln_id,
                target_file=target_vuln.target_file,
                language=runtime_info[0],
                summary="Adversarial PoC skipped (client or runner does not implement PoC hooks).",
            )

        language = runtime_info[0]
        patched_path = _resolve_safe_target_path(work_dir, target_vuln.target_file)
        if not patched_path or not patched_path.exists():
            return PoCVerificationResult(
                status="error",
                target_vuln_id=target_vuln.vuln_id,
                target_file=target_vuln.target_file,
                language=language,
                summary=f"Patched file missing for PoC verification: {target_vuln.target_file}",
            )

        patched_content = patched_path.read_text(encoding="utf-8", errors="ignore")
        pre_patch_content = pre_patch_files[target_vuln.target_file]

        prev_poc = state.get("poc_verification")
        prev_failure: Optional[str] = None
        if prev_poc:
            prev_dict = prev_poc.model_dump() if hasattr(prev_poc, "model_dump") else dict(prev_poc)
            if prev_dict.get("status") in ("red_failed_to_reproduce", "green_failed", "error"):
                prev_failure = (
                    f"Status: {prev_dict.get('status')}\n"
                    f"RED output: {prev_dict.get('red_output') or ''}\n"
                    f"GREEN output: {prev_dict.get('green_output') or ''}"
                ).strip()

        if step_logger:
            step_logger.log(
                "sandbox_verification",
                f"[Adversarial PoC] Generating Red-to-Green {language} security test for {target_vuln.vuln_id} ({target_vuln.target_file})...",
            )

        try:
            with llm_trace_context(
                run_id=state.get("run_id"),
                repo_name=state.get("repo_name"),
                node_name="adversarial_poc",
                vuln_id=target_vuln.vuln_id,
            ):
                poc_raw = await self.llm.generate_adversarial_poc(
                    file_path=target_vuln.target_file,
                    vulnerable_content=pre_patch_content,
                    patched_content=patched_content,
                    vuln_id=target_vuln.vuln_id,
                    vuln_description=target_vuln.description,
                    language=language,
                    previous_failure=prev_failure,
                )
        except Exception as exc:
            err_msg = f"Failed to generate adversarial PoC: {exc}"
            logger.warning(f"[Node 4] {err_msg}")
            return PoCVerificationResult(
                status="error",
                target_vuln_id=target_vuln.vuln_id,
                target_file=target_vuln.target_file,
                language=language,
                summary=err_msg,
            )

        poc_code = self._extract_code_block(poc_raw)
        if not poc_code:
            return PoCVerificationResult(
                status="error",
                target_vuln_id=target_vuln.vuln_id,
                target_file=target_vuln.target_file,
                language=language,
                summary="LLM returned empty adversarial PoC script.",
            )

        poc_run = await self.sandbox.run_adversarial_poc(
            repo_dir=work_dir,
            target_rel_path=target_vuln.target_file,
            pre_patch_content=pre_patch_content,
            poc_code=poc_code,
        )

        if poc_run.docker_unavailable or poc_run.status == "skipped":
            return PoCVerificationResult(
                status="skipped",
                target_vuln_id=target_vuln.vuln_id,
                target_file=target_vuln.target_file,
                language=poc_run.language,
                poc_filename=poc_run.poc_filename,
                poc_code=poc_code,
                red_exit_code=poc_run.red_exit_code,
                red_output=poc_run.red_output,
                summary="Adversarial PoC skipped (Docker unavailable in environment).",
            )

        if poc_run.status == "red_to_green_passed":
            summary = (
                f"Red-to-Green verified in offline --network none sandbox "
                f"(pre-patch RED exit {poc_run.red_exit_code} -> post-patch GREEN exit 0)."
            )
            if step_logger:
                step_logger.log("sandbox_verification", f"[Adversarial PoC] PASSED: {summary}")
            return PoCVerificationResult(
                status="red_to_green_passed",
                target_vuln_id=target_vuln.vuln_id,
                target_file=target_vuln.target_file,
                language=poc_run.language,
                poc_filename=poc_run.poc_filename,
                poc_code=poc_code,
                red_exit_code=poc_run.red_exit_code,
                red_reproduced=True,
                green_exit_code=0,
                green_passed=True,
                red_output=poc_run.red_output[:2000],
                green_output=poc_run.green_output[:2000],
                summary=summary,
            )

        summary = (
            f"Adversarial PoC failed ({poc_run.status}): "
            f"RED exit={poc_run.red_exit_code}, GREEN exit={poc_run.green_exit_code}."
        )
        if step_logger:
            step_logger.log("sandbox_verification", f"[Adversarial PoC] FAILED: {summary}", level="WARN")
        return PoCVerificationResult(
            status=poc_run.status,
            target_vuln_id=target_vuln.vuln_id,
            target_file=target_vuln.target_file,
            language=poc_run.language,
            poc_filename=poc_run.poc_filename,
            poc_code=poc_code,
            red_exit_code=poc_run.red_exit_code,
            red_reproduced=poc_run.red_reproduced,
            green_exit_code=poc_run.green_exit_code,
            green_passed=poc_run.green_passed,
            red_output=poc_run.red_output[:2000],
            green_output=poc_run.green_output[:2000],
            summary=summary,
        )

    async def sandbox_verification_node(self, raw_state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
        """Node 4: Executes two-stage dependency install and offline unit/build verification."""
        state = _to_dict(raw_state)
        work_dir = state["work_dir"]
        step_logger = self._get_step_logger(state)

        if step_logger:
            step_logger.start_step(
                "sandbox_verification",
                f"Launching two-stage isolated Docker sandbox for {work_dir}..."
            )

        logger.info(f"[Node 4] Running two-stage sandbox verification in {work_dir}")

        result = await self.sandbox.run_tests(work_dir)

        combined_output = (result.stdout + "\n" + result.stderr).lower()
        stage_failed = getattr(result, "stage_failed", None)
        verification_mode = getattr(result, "verification_mode", "test")

        docker_unavailable = any(
            phrase in combined_output
            for phrase in [
                "cannot connect to the docker daemon",
                "is the docker daemon running",
                "docker: not found",
                "docker: command not found",
            ]
        )

        if stage_failed == "stage1_install":
            # Only bypass Stage 1 if Docker itself is unavailable; registry/version errors must trigger reflection
            is_missing_runner = docker_unavailable
        else:
            missing_binary_patterns = (
                r"\bcommand not found\b",
                r"\b(?:sh|bash|ash|dash):\s+[^:\n]+:\s+not found\b",
                r"executable file not found in \$path",
            )
            is_missing_runner = (result.exit_code == 127) or docker_unavailable or (
                not result.passed and any(re.search(pat, combined_output) for pat in missing_binary_patterns)
            )

        explicit_skip = (
            "skipping" in combined_output
            and ("sandbox test" in combined_output or "sandbox execution" in combined_output)
        ) or "no test configuration detected" in combined_output

        sandbox_skipped = is_missing_runner or explicit_skip or (verification_mode == "skipped")
        is_verified = result.passed or sandbox_skipped
        final_test_output = result.stderr if not result.passed else result.stdout

        # Smart Hybrid Adversarial PoC Gate (required for SAST; SCA uses Two-Stage Sandbox)
        raw_remediated = state.get("remediated_vulns") or ([state["active_vuln"]] if state.get("active_vuln") else [])
        remediated_vulns = [_normalize_vuln(v) for v in raw_remediated if v is not None]
        poc_verification = PoCVerificationResult(
            status="not_applicable",
            summary="SCA dependency fix verified via Two-Stage Sandbox & manifest check.",
        )

        if is_verified and any(v.source == ScannerSource.SEMGREP.value for v in remediated_vulns):
            poc_verification = await self._run_sast_adversarial_poc_gate(
                state=state,
                remediated_vulns=remediated_vulns,
                step_logger=step_logger,
            )
            if poc_verification.status == "red_to_green_passed":
                is_verified = True
                sandbox_skipped = False
                poc_note = f"[Adversarial PoC PASSED] {poc_verification.summary}"
                final_test_output = f"{final_test_output}\n{poc_note}".strip()
            elif poc_verification.status in ("red_failed_to_reproduce", "green_failed", "error"):
                is_verified = False
                sandbox_skipped = False
                poc_err = (
                    f"[Adversarial PoC Verification Failed: {poc_verification.status}]\n"
                    f"Summary: {poc_verification.summary}\n"
                    f"RED output: {poc_verification.red_output or ''}\n"
                    f"GREEN output: {poc_verification.green_output or ''}"
                ).strip()
                final_test_output = f"{final_test_output}\n{poc_err}".strip()

        if step_logger:
            if result.stdout:
                for line in result.stdout.strip().splitlines()[:12]:
                    step_logger.log("sandbox_verification", line)
            if result.stderr:
                for line in result.stderr.strip().splitlines()[:12]:
                    step_logger.log("sandbox_verification", line, level="WARN")

            if is_verified and poc_verification.status == "red_to_green_passed":
                step_logger.complete_step(
                    "sandbox_verification",
                    f"Sandbox + Adversarial PoC verified Red->Green in offline --network none container!"
                )
            elif is_verified and not sandbox_skipped:
                mode_label = (
                    "Build/typecheck fallback"
                    if verification_mode == "build_fallback"
                    else "PHP syntax check"
                    if verification_mode == "syntax_check"
                    else "Unit and regression tests"
                )
                step_logger.complete_step(
                    "sandbox_verification",
                    f"{mode_label} verified successfully in offline Stage 2 sandbox! (Exit code: {result.exit_code})"
                )
            elif is_verified and sandbox_skipped:
                step_logger.complete_step(
                    "sandbox_verification",
                    f"Sandbox verification bypassed: Test runner/Docker unavailable or no test/build configuration found (Exit code: {result.exit_code})."
                )
            elif poc_verification.status in ("red_failed_to_reproduce", "green_failed", "error"):
                step_logger.fail_step(
                    "sandbox_verification",
                    f"Adversarial PoC verification failed ({poc_verification.status}). Routing to reflection loop."
                )
            elif stage_failed == "stage1_install":
                step_logger.fail_step(
                    "sandbox_verification",
                    f"Stage 1 dependency install failed (Exit code: {result.exit_code}). Routing to reflection loop."
                )
            else:
                step_logger.fail_step(
                    "sandbox_verification",
                    f"Sandbox verification failed (Exit code: {result.exit_code}). Routing to reflection loop."
                )

        logger.info(
            f"Sandbox test result: Passed={result.passed}, ExitCode={result.exit_code}, "
            f"Skipped={sandbox_skipped}, Mode={verification_mode}, StageFailed={stage_failed}, "
            f"PoC={poc_verification.status}"
        )
        return {
            "is_verified": is_verified,
            "sandbox_skipped": sandbox_skipped,
            "test_output": final_test_output,
            "poc_verification": poc_verification,
        }

    async def reflection_and_retry_node(self, raw_state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
        """Node 5: Manages retry counter and reflection loop."""
        state = _to_dict(raw_state)
        retry_count = state.get("retry_count", 0) + 1
        logger.warning(f"[Node 5] Reflection loop retry {retry_count}/{state.get('max_retries', 3)}")

        return {
            "retry_count": retry_count
        }

    @classmethod
    def _summarize_vuln_batch(cls, vulns: List[VulnerabilityItem]) -> tuple[str, str, str]:
        """Return concise (vuln_summary, highest_severity, target_files_summary) for notifications."""
        primary = vulns[0]
        if len(vulns) > 1:
            vuln_summary = f"{len(vulns)} issues ({primary.vuln_id} + {len(vulns) - 1} more)"
        else:
            vuln_summary = primary.vuln_id
        highest_sev = cls._highest_severity(vulns)
        files_summary = ", ".join(sorted({v.target_file for v in vulns}))
        return vuln_summary, highest_sev, files_summary

    async def human_approval_gate(self, raw_state: Union[SecurityAgentState, Dict[str, Any]]) -> Dict[str, Any]:
        """Node 6: Manages approval routing between auto-PR creation and strict HITL."""
        state = _to_dict(raw_state)
        active_vuln: Optional[VulnerabilityItem] = _normalize_vuln(state.get("active_vuln"))
        remediated_raw = state.get("remediated_vulns") or []
        remediated_list: List[VulnerabilityItem] = [_normalize_vuln(v) for v in remediated_raw if v is not None]
        if not remediated_list and active_vuln:
            remediated_list = [active_vuln]

        is_verified = state.get("is_verified", False)
        mode = os.environ.get("APPROVAL_WORKFLOW_MODE", "auto_pr_approve_merge").lower()

        if mode == "strict_hitl_open_pr":
            logger.info("[Node 6] Strict HITL mode: Awaiting human approval before creating PR...")
            # If n8n webhook URL is set, dispatch notification
            n8n_raw = getattr(settings, "n8n_webhook_url", None) or os.environ.get("N8N_WEBHOOK_URL") or os.environ.get("WEBHOOK_URL") or "http://n8n:5678/webhook"
            if n8n_raw and remediated_list:
                n8n_clean = n8n_raw.rstrip('/')
                if not n8n_clean.endswith('/webhook') and not n8n_clean.endswith('/webhook-test'):
                    webhook_endpoint = f"{n8n_clean}/webhook/security-bot-approval"
                else:
                    webhook_endpoint = f"{n8n_clean}/security-bot-approval"

                vuln_summary, highest_sev, files_summary = self._summarize_vuln_batch(remediated_list)
                telegram_chat_id = os.environ.get("TELEGRAM_CHAT_ID")
                payload = {
                    "run_id": state.get("run_id"),
                    "repo_name": state.get("repo_name"),
                    "vuln_id": vuln_summary,
                    "severity": highest_sev,
                    "target_file": files_summary,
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
                                vuln_id=vuln_summary,
                                severity=highest_sev,
                                target_file=files_summary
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
        """Node 7: Pushes branch to GitHub/GitLab and creates Pull Request (supports single & bundled remediations)."""
        state = _to_dict(raw_state)
        active_vuln: Optional[VulnerabilityItem] = _normalize_vuln(state.get("active_vuln"))
        remediated_raw = state.get("remediated_vulns") or []
        remediated_list: List[VulnerabilityItem] = [_normalize_vuln(v) for v in remediated_raw if v is not None]
        if not remediated_list and active_vuln:
            remediated_list = [active_vuln]

        step_logger = self._get_step_logger(state)

        # Idempotency guard: if PR already created for this run, do not deliver again
        existing_pr = state.get("pr_url")
        if existing_pr:
            logger.info(f"[Node 7] PR already delivered for {state.get('repo_name')} ({state.get('run_id')}): {existing_pr}")
            if step_logger:
                step_logger.complete_step("pr_delivery", f"PR already delivered: {existing_pr}")
            return {"pr_url": existing_pr}

        if not remediated_list:
            if step_logger:
                step_logger.fail_step("pr_delivery", "No active vulnerability to deliver PR for.")
            return {"error_message": "No active vulnerability to deliver PR for."}

        primary_vuln = remediated_list[0]
        is_batch = len(remediated_list) > 1
        repo_name = state["repo_name"]
        repo_url = state["repo_url"]
        work_dir = state["work_dir"]

        if is_batch:
            run_tag = re.sub(r"[^a-zA-Z0-9_\-]", "-", str(state.get("run_id") or "batch").lower())
            branch_name = f"fix/security-batch-{run_tag}"
            commit_msg = f"fix(security): resolve {len(remediated_list)} vulnerabilities in {repo_name}"
            pr_title = f"fix(security): resolve {len(remediated_list)} vulnerabilities"
        else:
            clean_id = re.sub(r"[^a-zA-Z0-9_\-]", "-", primary_vuln.vuln_id.lower())
            branch_name = f"fix/{clean_id}"
            commit_msg = f"fix(security): resolve {primary_vuln.vuln_id} in {primary_vuln.target_file}"
            pr_title = f"fix(security): resolve {primary_vuln.vuln_id}"

        if step_logger:
            step_logger.start_step(
                "pr_delivery",
                f"Preparing Git branch '{branch_name}' and creating Pull Request on {repo_name} ({len(remediated_list)} issue(s))..."
            )

        logger.info(f"[Node 7] Delivery: Creating PR for branch {branch_name} on {repo_name} ({len(remediated_list)} issue(s))")

        # Helper to execute git command safely with timeout & token scrubbing
        async def run_git_cmd(args: List[str], error_prefix: str, auth_token: Optional[str] = None) -> bool:
            try:
                if not os.path.isdir(work_dir):
                    os.makedirs(work_dir, exist_ok=True)
                rc, _, err = await _exec_git(args, cwd=work_dir, token=auth_token)
                if rc != 0:
                    logger.warning(f"{error_prefix}: {err.strip()}")
                    return False
                return True
            except Exception as e:
                logger.warning(f"{error_prefix} exception: {_scrub_secrets(str(e), [auth_token])}")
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

        # Push branch to GitHub remote (auth header via env, never embedded in URL)
        if repo_url.startswith(("http://", "https://", "git@")) and token:
            push_url = f"https://github.com/{owner}/{repo_name}.git"
            if step_logger:
                step_logger.log("pr_delivery", f"Pushing branch '{branch_name}' to GitHub remote...")
            push_ok = await run_git_cmd(
                ["git", "push", "-u", push_url, branch_name, "--force"],
                "Git push",
                auth_token=token,
            )
            if push_ok:
                if step_logger:
                    step_logger.log("pr_delivery", f"Branch '{branch_name}' successfully pushed to GitHub remote.")
            else:
                if step_logger:
                    step_logger.log("pr_delivery", "Git push failed. Verify GITHUB_TOKEN write permissions.", level="WARN")

        pr_body = self.github.format_pr_body(
            vuln=primary_vuln,
            diff_text=state.get("generated_diff", "Diff not available"),
            test_output=state.get("test_output"),
            sandbox_skipped=state.get("sandbox_skipped", False),
            vulns=remediated_list,
            poc_verification=state.get("poc_verification"),
        )

        pr_url = await self.github.create_pull_request(
            repo_owner=owner,
            repo_name=repo_name,
            head_branch=branch_name,
            base_branch=state.get("target_branch", "main"),
            title=pr_title,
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
                vuln_summary, highest_sev, files_summary = self._summarize_vuln_batch(remediated_list)
                tg_res = await telegram_service.send_pr_merge_prompt(
                    chat_id=telegram_chat_id,
                    run_id=state.get("run_id"),
                    repo_name=repo_name,
                    vuln_id=vuln_summary,
                    severity=highest_sev,
                    target_file=files_summary,
                    pr_url=pr_url,
                    pr_number=pr_number
                )
                if tg_res:
                    logger.info(f"[Node 7] Dispatched Telegram PR merge prompt for {repo_name} (#{pr_number})")
                    if step_logger:
                        step_logger.log("pr_delivery", f"Telegram approval notification sent to chat {telegram_chat_id}.")
                else:
                    logger.warning(f"[Node 7] Telegram PR merge prompt returned None for {repo_name} (#{pr_number}) after retries.")
                    if step_logger:
                        step_logger.log("pr_delivery", "Telegram notification failed or timed out after retries.", level="WARN")
            except Exception as te:
                logger.warning(f"Failed to dispatch Telegram PR merge prompt: {te}")
                if step_logger:
                    step_logger.log("pr_delivery", f"Telegram notification error: {type(te).__name__}", level="WARN")

        return {
            "pr_url": pr_url
        }
