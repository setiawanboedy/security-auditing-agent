import os
import tempfile
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

from src.graph.nodes import SecurityAgentNodes
from src.sandbox.docker_runner import DockerSandboxRunner, PoCRunResult, TestRunResult
from src.schemas.state import (
    PoCVerificationResult,
    ScannerSource,
    SeverityLevel,
    VulnerabilityItem,
)
from src.vcs.github import GitHubClient


def test_detect_poc_runtime_mapping():
    assert DockerSandboxRunner.detect_poc_runtime("app/auth.py")[0] == "python"
    assert DockerSandboxRunner.detect_poc_runtime("routes/search.js")[0] == "node"
    assert DockerSandboxRunner.detect_poc_runtime("src/handler.ts")[0] == "node"
    assert DockerSandboxRunner.detect_poc_runtime("app/Http/UserController.php")[0] == "php"
    assert DockerSandboxRunner.detect_poc_runtime("README.md") is None


@pytest.mark.asyncio
async def test_run_adversarial_poc_red_to_green_passed():
    with tempfile.TemporaryDirectory() as repo_dir, tempfile.TemporaryDirectory() as staging_root:
        target_path = os.path.join(repo_dir, "query.py")
        pre_patch = 'def build(u): return f"SELECT * FROM users WHERE name = {u}"\n'
        patched = 'def build(u): return ("SELECT * FROM users WHERE name = ?", (u,))\n'
        with open(target_path, "w", encoding="utf-8") as f:
            f.write(patched)

        runner = DockerSandboxRunner(staging_base_dir=staging_root)
        calls = []
        observed_file_contents = []

        async def fake_exec(*args, **kwargs):
            idx = len(calls)
            calls.append(list(args))
            # Inspect the staged file content at execution time
            w_idx = args.index("-v") + 1
            staged_dir = args[w_idx].split(":/app:rw")[0]
            with open(os.path.join(staged_dir, "query.py"), "r", encoding="utf-8") as sf:
                observed_file_contents.append(sf.read())

            proc = MagicMock()
            if idx == 0:  # RED phase on vulnerable pre-patch code
                proc.returncode = 1
                proc.communicate = AsyncMock(return_value=(b"", b"AssertionError: SQLi reproduced"))
            else:  # GREEN phase on patched code
                proc.returncode = 0
                proc.communicate = AsyncMock(return_value=(b"OK: parameterized query verified", b""))
            return proc

        with patch("src.sandbox.docker_runner.asyncio.create_subprocess_exec", side_effect=fake_exec), \
             patch.object(runner, "_is_running_in_container", return_value=False):
            res = await runner.run_adversarial_poc(
                repo_dir=repo_dir,
                target_rel_path="query.py",
                pre_patch_content=pre_patch,
                poc_code="import query\nassert isinstance(query.build('x'), tuple)\n",
            )

        assert res.passed is True
        assert res.status == "red_to_green_passed"
        assert res.red_reproduced is True
        assert res.red_exit_code == 1
        assert res.green_passed is True
        assert res.green_exit_code == 0
        assert len(calls) == 2
        assert observed_file_contents[0] == pre_patch
        assert observed_file_contents[1] == patched
        # Both containers must run strictly offline (--network none)
        assert calls[0][calls[0].index("--network") + 1] == "none"
        assert calls[1][calls[1].index("--network") + 1] == "none"
        # Staging cleaned and repo free of PoC script
        assert os.listdir(staging_root) == []
        assert not os.path.exists(os.path.join(repo_dir, "_secbot_poc_test.py"))


@pytest.mark.asyncio
async def test_run_adversarial_poc_stops_if_red_does_not_reproduce():
    with tempfile.TemporaryDirectory() as repo_dir, tempfile.TemporaryDirectory() as staging_root:
        with open(os.path.join(repo_dir, "query.py"), "w", encoding="utf-8") as f:
            f.write("x = 1\n")

        runner = DockerSandboxRunner(staging_base_dir=staging_root)
        calls = []

        async def fake_exec(*args, **kwargs):
            calls.append(list(args))
            proc = MagicMock()
            proc.returncode = 0  # Weak PoC that passes even on vulnerable code
            proc.communicate = AsyncMock(return_value=(b"passed unexpectedly", b""))
            return proc

        with patch("src.sandbox.docker_runner.asyncio.create_subprocess_exec", side_effect=fake_exec), \
             patch.object(runner, "_is_running_in_container", return_value=False):
            res = await runner.run_adversarial_poc(
                repo_dir=repo_dir,
                target_rel_path="query.py",
                pre_patch_content="x = 0\n",
                poc_code="assert True\n",
            )

        assert res.passed is False
        assert res.status == "red_failed_to_reproduce"
        assert res.red_reproduced is False
        assert len(calls) == 1
        assert os.listdir(staging_root) == []


@pytest.mark.asyncio
async def test_smart_hybrid_gate_skips_poc_for_pure_sca():
    mock_llm = AsyncMock()
    mock_sandbox = AsyncMock()
    mock_sandbox.run_tests.return_value = TestRunResult(passed=True, exit_code=0, stdout="ok", stderr="")

    nodes = SecurityAgentNodes(llm_client=mock_llm, sandbox_runner=mock_sandbox)
    sca_vuln = VulnerabilityItem(
        vuln_id="CVE-2024-21538",
        source=ScannerSource.TRIVY.value,
        severity=SeverityLevel.HIGH.value,
        target_file="package.json",
        description="Dependency CVE",
        package_name="nanoid",
        installed_version="3.3.7",
        fixed_version="3.3.8",
    )

    out = await nodes.sandbox_verification_node(
        {
            "work_dir": "/tmp/mock",
            "remediated_vulns": [sca_vuln],
            "pre_patch_files": {"package.json": "{}"},
        }
    )

    assert out["is_verified"] is True
    assert out["poc_verification"].status == "not_applicable"
    mock_llm.generate_adversarial_poc.assert_not_called()
    mock_sandbox.run_adversarial_poc.assert_not_called()


@pytest.mark.asyncio
async def test_smart_hybrid_gate_verifies_sast_red_to_green_and_routes_green_failure():
    with tempfile.TemporaryDirectory() as work_dir:
        with open(os.path.join(work_dir, "auth.py"), "w", encoding="utf-8") as f:
            f.write("def check(x): return x == 'safe'\n")

        sast_vuln = VulnerabilityItem(
            vuln_id="python.lang.security.audit.sqli",
            source=ScannerSource.SEMGREP.value,
            severity=SeverityLevel.CRITICAL.value,
            target_file="auth.py",
            description="SQL Injection detected",
        )

        # Case 1: Red -> Green PASS
        mock_llm = AsyncMock()
        mock_llm.generate_adversarial_poc.return_value = "```python\nassert True\n```"
        mock_sandbox = AsyncMock()
        mock_sandbox.run_tests.return_value = TestRunResult(passed=True, exit_code=0, stdout="unit ok", stderr="")
        mock_sandbox.run_adversarial_poc.return_value = PoCRunResult(
            passed=True,
            status="red_to_green_passed",
            red_exit_code=1,
            red_reproduced=True,
            green_exit_code=0,
            green_passed=True,
            red_output="SQLi exploited",
            green_output="SQLi blocked",
            poc_filename="_secbot_poc_test.py",
            language="python",
        )

        nodes = SecurityAgentNodes(llm_client=mock_llm, sandbox_runner=mock_sandbox)
        res_pass = await nodes.sandbox_verification_node(
            {
                "run_id": "run-poc-1",
                "repo_name": "sec-app",
                "work_dir": work_dir,
                "remediated_vulns": [sast_vuln],
                "pre_patch_files": {"auth.py": "def check(x): return True\n"},
            }
        )
        assert res_pass["is_verified"] is True
        assert res_pass["sandbox_skipped"] is False
        assert res_pass["poc_verification"].status == "red_to_green_passed"
        assert res_pass["poc_verification"].red_exit_code == 1
        assert res_pass["poc_verification"].green_exit_code == 0

        # Case 2: Green FAILED -> must block verification and trigger reflection loop
        mock_sandbox.run_adversarial_poc.return_value = PoCRunResult(
            passed=False,
            status="green_failed",
            red_exit_code=1,
            red_reproduced=True,
            green_exit_code=1,
            green_passed=False,
            red_output="SQLi exploited",
            green_output="Still vulnerable to UNION SELECT",
            poc_filename="_secbot_poc_test.py",
            language="python",
        )
        res_fail = await nodes.sandbox_verification_node(
            {
                "run_id": "run-poc-2",
                "repo_name": "sec-app",
                "work_dir": work_dir,
                "remediated_vulns": [sast_vuln],
                "pre_patch_files": {"auth.py": "def check(x): return True\n"},
            }
        )
        assert res_fail["is_verified"] is False
        assert res_fail["poc_verification"].status == "green_failed"
        assert "[Adversarial PoC Verification Failed: green_failed]" in res_fail["test_output"]
        assert "UNION SELECT" in res_fail["test_output"]


def test_format_pr_body_includes_red_to_green_poc_proof():
    gh = GitHubClient(token="dummy")
    vuln = VulnerabilityItem(
        vuln_id="python.lang.security.audit.sqli",
        source=ScannerSource.SEMGREP.value,
        severity=SeverityLevel.CRITICAL.value,
        target_file="auth.py",
        description="SQL Injection",
    )
    poc = PoCVerificationResult(
        status="red_to_green_passed",
        target_vuln_id=vuln.vuln_id,
        target_file="auth.py",
        language="python",
        poc_filename="_secbot_poc_test.py",
        poc_code="import auth\nassert auth.check('safe')\n",
        red_exit_code=1,
        red_reproduced=True,
        green_exit_code=0,
        green_passed=True,
        red_output="AssertionError: vulnerable",
        green_output="Passed: fixed",
    )

    body = gh.format_pr_body(vuln, "--- a/auth.py\n+++ b/auth.py", "tests ok", poc_verification=poc)
    assert "Adversarial PoC Verification (Red -> Green Proof)" in body
    assert "VERIFIED RED -> GREEN" in body
    assert "exit 1" in body and "exit 0" in body
    assert "_secbot_poc_test.py" in body
    assert "AssertionError: vulnerable" in body
