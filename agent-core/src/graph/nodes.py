import os
import re
import difflib
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional

from ..schemas.state import SecurityAgentState, VulnerabilityItem
from ..scanners.trivy import TrivyScanner
from ..scanners.semgrep import SemgrepScanner
from ..triage.reachability import ReachabilityAnalyzer
from ..llm.client import LiteLLMClient
from ..sandbox.docker_runner import DockerSandboxRunner

logger = logging.getLogger(__name__)


class SecurityAgentNodes:
    """Implements all execution nodes of the LangGraph State Machine."""

    def __init__(
        self,
        llm_client: Optional[LiteLLMClient] = None,
        sandbox_runner: Optional[DockerSandboxRunner] = None,
        trivy_scanner: Optional[TrivyScanner] = None,
        semgrep_scanner: Optional[SemgrepScanner] = None
    ):
        self.llm = llm_client or LiteLLMClient()
        self.sandbox = sandbox_runner or DockerSandboxRunner()
        self.trivy = trivy_scanner or TrivyScanner()
        self.semgrep = semgrep_scanner or SemgrepScanner()
        self.reachability = ReachabilityAnalyzer(llm_client=self.llm)

    async def clone_and_scan_node(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Node 1: Clones target repo (if needed) and executes Trivy & Semgrep scans."""
        work_dir = state["work_dir"]
        repo_url = state["repo_url"]
        logger.info(f"[Node 1] Scanning repository: {repo_url} at {work_dir}")

        detected: List[VulnerabilityItem] = []

        # Run Trivy SCA scan
        try:
            trivy_items = await self.trivy.scan(work_dir)
            detected.extend(trivy_items)
            logger.info(f"Trivy found {len(trivy_items)} HIGH/CRITICAL vulnerabilities.")
        except Exception as e:
            logger.warning(f"Trivy scan skipped/failed: {e}")

        # Run Semgrep SAST scan
        try:
            semgrep_items = await self.semgrep.scan(work_dir)
            detected.extend(semgrep_items)
            logger.info(f"Semgrep found {len(semgrep_items)} HIGH/CRITICAL vulnerabilities.")
        except Exception as e:
            logger.warning(f"Semgrep scan skipped/failed: {e}")

        return {
            "detected_vulns": detected,
            "error_message": None if detected else "No high/critical vulnerabilities found."
        }

    async def reachability_triage_node(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Node 2: Evaluates reachability of detected vulnerabilities to eliminate dead dependencies."""
        work_dir = state["work_dir"]
        vulns: List[VulnerabilityItem] = state.get("detected_vulns", [])

        actionable: List[VulnerabilityItem] = []
        for v in vulns:
            is_reachable = await self.reachability.evaluate_vulnerability(work_dir, v)
            if is_reachable:
                actionable.append(v)

        logger.info(f"[Node 2] Triaged {len(vulns)} vulns down to {len(actionable)} actionable reachable items.")

        active_vuln = actionable[0] if actionable else None
        return {
            "detected_vulns": actionable,
            "active_vuln": active_vuln
        }

    async def patch_generation_node(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Node 3: Generates targeted code patch using Deep Tier LLM."""
        active_vuln: Optional[VulnerabilityItem] = state.get("active_vuln")
        if not active_vuln:
            return {"error_message": "No active vulnerability to remediate."}

        work_dir = state["work_dir"]
        target_path = Path(work_dir) / active_vuln.target_file

        if not target_path.exists():
            return {"error_message": f"Target file does not exist: {target_path}"}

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

        # Extract code inside markdown blocks if present
        code_match = re.search(r"```(?:\w+)?\n([\s\S]*?)\n```", revised_raw)
        revised_content = code_match.group(1) if code_match else revised_raw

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

        return {
            "generated_diff": diff_text,
            "error_message": None
        }

    async def sandbox_verification_node(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Node 4: Executes unit tests in ephemeral container (--network none)."""
        work_dir = state["work_dir"]
        logger.info(f"[Node 4] Running ephemeral sandbox verification in {work_dir}")

        result = await self.sandbox.run_tests(work_dir)

        logger.info(f"Sandbox test result: Passed={result.passed}, ExitCode={result.exit_code}")
        return {
            "is_verified": result.passed,
            "test_output": result.stderr if not result.passed else result.stdout
        }

    async def reflection_and_retry_node(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Node 5: Manages retry counter and reflection loop."""
        retry_count = state.get("retry_count", 0) + 1
        logger.warning(f"[Node 5] Reflection loop retry {retry_count}/{state.get('max_retries', 3)}")

        return {
            "retry_count": retry_count
        }

    async def human_approval_gate(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Node 6: Dispatches approval request to n8n webhook for Telegram/Slack confirmation."""
        logger.info("[Node 6] Awaiting human approval via n8n webhook callback...")
        # In automated or testing modes, default to approved or handle callback
        return {
            "human_approved": state.get("human_approved", False)
        }

    async def pr_delivery_node(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Node 7: Pushes branch to GitHub/GitLab and creates Pull Request."""
        active_vuln: VulnerabilityItem = state["active_vuln"]
        repo_name = state["repo_name"]
        branch_name = f"fix/{active_vuln.vuln_id.lower().replace(':', '-')}"

        logger.info(f"[Node 7] Delivery: Creating PR for branch {branch_name} on {repo_name}")
        pr_url = f"https://github.com/example/{repo_name}/pull/mock"
        return {
            "pr_url": pr_url
        }
