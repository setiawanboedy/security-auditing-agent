import os
import json
import tempfile
import pytest
from unittest.mock import AsyncMock

from src.schemas.state import SecurityAgentState, VulnerabilityItem, ScannerSource, SeverityLevel
from src.graph.nodes import SecurityAgentNodes
from src.graph.workflow import create_security_agent_graph
from src.sandbox.docker_runner import TestRunResult


@pytest.mark.asyncio
async def test_full_remediation_e2e_flow():
    # Setup self-contained temporary working directory with simulated target files
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as target_dir:
        # Create self-contained package.json
        pkg_json = {
            "name": "sample-vulnerable-app",
            "version": "1.0.0",
            "dependencies": {
                "nanoid": "3.3.7"
            }
        }
        with open(os.path.join(target_dir, "package.json"), "w", encoding="utf-8") as f:
            json.dump(pkg_json, f, indent=2)

        # Create self-contained server.js importing nanoid
        with open(os.path.join(target_dir, "server.js"), "w", encoding="utf-8") as f:
            f.write("const { nanoid } = require('nanoid');\nconsole.log(nanoid());\n")

        # 1. Setup Mock LLM Client
        mock_llm = AsyncMock()
        mock_llm.generate_code_patch.return_value = (
            "```json\n"
            "{\n"
            "  \"name\": \"sample-vulnerable-app\",\n"
            "  \"version\": \"1.0.0\",\n"
            "  \"dependencies\": {\n"
            "    \"nanoid\": \"3.3.8\"\n"
            "  }\n"
            "}\n"
            "```"
        )
        mock_llm.check_reachability.return_value = {"raw": '{"is_reachable": true}'}

        # 2. Setup Mock Sandbox Runner
        mock_sandbox = AsyncMock()
        mock_sandbox.run_tests.return_value = TestRunResult(
            passed=True,
            exit_code=0,
            stdout="[PASS] 3 tests passed",
            stderr=""
        )

        # 3. Setup Mock Scanners pre-populated with nanoid CVE
        mock_trivy = AsyncMock()
        mock_trivy.scan.return_value = [
            VulnerabilityItem(
                vuln_id="CVE-2024-21538",
                source=ScannerSource.TRIVY.value,
                severity=SeverityLevel.HIGH.value,
                target_file="package.json",
                description="Nano ID predictable random ID generator",
                package_name="nanoid",
                installed_version="3.3.7",
                fixed_version="3.3.8"
            )
        ]

        mock_semgrep = AsyncMock()
        mock_semgrep.scan.return_value = []

        # 4. Setup Mock GitHub Client
        mock_github = AsyncMock()
        mock_github.format_pr_body.return_value = "Mock PR body content"
        mock_github.create_pull_request.return_value = "https://github.com/my-org/sample-vulnerable-app/pull/1"

        # Initialize Nodes & Workflow Graph
        agent_nodes = SecurityAgentNodes(
            llm_client=mock_llm,
            sandbox_runner=mock_sandbox,
            trivy_scanner=mock_trivy,
            semgrep_scanner=mock_semgrep,
            github_client=mock_github
        )
        graph = create_security_agent_graph(agent_nodes)

        # Initial State (pre-approved for end-to-end traversal)
        initial_state = SecurityAgentState(
            repo_url="https://github.com/my-org/sample-vulnerable-app.git",
            repo_name="sample-vulnerable-app",
            target_branch="main",
            work_dir=target_dir,
            human_approved=True
        )

        # Execute LangGraph Pipeline
        final_state_raw = await graph.ainvoke(initial_state)
        final_state = SecurityAgentState(**final_state_raw) if isinstance(final_state_raw, dict) else final_state_raw

        # Assertions on Pipeline Results
        assert len(final_state.detected_vulns) == 1
        assert final_state.active_vuln is not None
        assert final_state.active_vuln.vuln_id == "CVE-2024-21538"
        assert final_state.active_vuln.is_reachable is True
        assert final_state.is_verified is True
        assert final_state.generated_diff is not None
        assert "-    \"nanoid\": \"3.3.7\"" in final_state.generated_diff
        assert "+    \"nanoid\": \"3.3.8\"" in final_state.generated_diff
        assert final_state.pr_url == "https://github.com/my-org/sample-vulnerable-app/pull/1"
