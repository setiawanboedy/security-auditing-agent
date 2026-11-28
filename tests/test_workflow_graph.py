import pytest
from src.schemas.state import SecurityAgentState, VulnerabilityItem, ScannerSource, SeverityLevel
from src.graph.workflow import (
    should_continue_after_scan,
    should_continue_after_triage,
    route_sandbox_result,
    route_approval,
    create_security_agent_graph
)
from src.graph.nodes import SecurityAgentNodes


def test_routing_after_scan():
    empty_state = SecurityAgentState(
        repo_url="https://github.com/org/repo.git",
        repo_name="repo",
        work_dir="/tmp/repo"
    )
    assert should_continue_after_scan(empty_state) == "__end__"

    vuln = VulnerabilityItem(
        vuln_id="CVE-2024-1111",
        source=ScannerSource.TRIVY.value,
        severity=SeverityLevel.HIGH.value,
        target_file="package.json",
        description="Vulnerability test"
    )
    state_with_vulns = SecurityAgentState(
        repo_url="https://github.com/org/repo.git",
        repo_name="repo",
        work_dir="/tmp/repo",
        detected_vulns=[vuln]
    )
    assert should_continue_after_scan(state_with_vulns) == "reachability_triage"


def test_routing_sandbox_and_reflection():
    state = SecurityAgentState(
        repo_url="https://github.com/org/repo.git",
        repo_name="repo",
        work_dir="/tmp/repo",
        is_verified=False,
        retry_count=1,
        max_retries=3
    )
    assert route_sandbox_result(state) == "reflection_and_retry"

    state.retry_count = 3
    assert route_sandbox_result(state) == "__end__"

    state.is_verified = True
    assert route_sandbox_result(state) == "human_approval"


def test_routing_approval():
    state = SecurityAgentState(
        repo_url="https://github.com/org/repo.git",
        repo_name="repo",
        work_dir="/tmp/repo",
        human_approved=False
    )
    assert route_approval(state) == "__end__"

    state.human_approved = True
    assert route_approval(state) == "pr_delivery"


@pytest.mark.asyncio
async def test_patch_generation_extracts_complete_block_and_protects_file(tmp_path, monkeypatch):
    from unittest.mock import AsyncMock
    nodes = SecurityAgentNodes()

    target_file = tmp_path / "Dockerfile"
    target_file.write_text("FROM php:8.1-fpm-alpine\nENV APP=/app\nCMD php artisan serve\n")

    # Simulate LLM returning conversational text, intermediate snippet, then full revised file
    mock_llm_response = (
        "Here is the plan:\n"
        "```dockerfile\n"
        "USER www-data\n"
        "```\n"
        "And here is the complete revised Dockerfile:\n"
        "```dockerfile\n"
        "FROM php:8.1-fpm-alpine\n"
        "ENV APP=/app\n"
        "USER www-data\n"
        "CMD php artisan serve\n"
        "```\n"
    )
    nodes.llm.generate_code_patch = AsyncMock(return_value=mock_llm_response)

    state = {
        "work_dir": str(tmp_path),
        "active_vuln": {
            "vuln_id": "dockerfile.security.missing-user.missing-user",
            "source": "semgrep",
            "severity": "CRITICAL",
            "target_file": "Dockerfile",
            "description": "missing user"
        }
    }

    result = await nodes.patch_generation_node(state)
    assert result.get("error_message") is None
    revised = target_file.read_text()
    assert "USER www-data" in revised
    assert "FROM php:8.1-fpm-alpine" in revised
    assert "CMD php artisan serve" in revised


@pytest.mark.asyncio
async def test_patch_generation_remaps_lockfile_to_manifest(tmp_path):
    from unittest.mock import AsyncMock
    nodes = SecurityAgentNodes()

    # Create yarn.lock and package.json
    yarn_lock = tmp_path / "yarn.lock"
    yarn_lock.write_text("# yarn lockfile v1\n")

    pkg_json = tmp_path / "package.json"
    pkg_json.write_text('{\n  "dependencies": {\n    "tar": "6.1.11"\n  }\n}\n')

    # LLM should receive package.json and return patched package.json
    mock_llm_response = '```json\n{\n  "dependencies": {\n    "tar": "6.2.1"\n  }\n}\n```'
    nodes.llm.generate_code_patch = AsyncMock(return_value=mock_llm_response)

    state = {
        "work_dir": str(tmp_path),
        "active_vuln": {
            "vuln_id": "CVE-2026-75604",
            "source": "trivy",
            "severity": "HIGH",
            "target_file": "yarn.lock",
            "description": "tar vulnerability"
        }
    }

    result = await nodes.patch_generation_node(state)
    assert result.get("error_message") is None
    # package.json should have been patched, NOT yarn.lock
    revised_pkg = pkg_json.read_text()
    assert '"tar": "6.2.1"' in revised_pkg


@pytest.mark.asyncio
async def test_sandbox_verification_bypasses_missing_runner_exit_code_127():
    from unittest.mock import AsyncMock
    from src.sandbox.docker_runner import TestRunResult

    nodes = SecurityAgentNodes()
    nodes.sandbox.run_tests = AsyncMock(return_value=TestRunResult(
        passed=False,
        exit_code=127,
        stdout="",
        stderr="sh: jest: not found\n"
    ))

    state = {
        "work_dir": "/tmp/dummy",
        "retry_count": 0,
        "max_retries": 3
    }

    result = await nodes.sandbox_verification_node(state)
    assert result["is_verified"] is True
    assert result["sandbox_skipped"] is True

    # State machine routing check: must proceed to human_approval, NOT reflection_and_retry
    agent_state = SecurityAgentState(
        repo_url="https://github.com/org/repo.git",
        repo_name="repo",
        work_dir="/tmp/dummy",
        is_verified=result["is_verified"],
        sandbox_skipped=result["sandbox_skipped"]
    )
    assert route_sandbox_result(agent_state) == "human_approval"


@pytest.mark.asyncio
async def test_sandbox_verification_routes_genuine_failure_to_reflection():
    from unittest.mock import AsyncMock
    from src.sandbox.docker_runner import TestRunResult

    nodes = SecurityAgentNodes()
    nodes.sandbox.run_tests = AsyncMock(return_value=TestRunResult(
        passed=False,
        exit_code=1,
        stdout="Test suite failed",
        stderr="AssertionError: expected true to be false"
    ))

    state = {
        "work_dir": "/tmp/dummy",
        "retry_count": 0,
        "max_retries": 3
    }

    result = await nodes.sandbox_verification_node(state)
    assert result["is_verified"] is False
    assert result["sandbox_skipped"] is False

    # State machine routing check: must proceed to reflection_and_retry
    agent_state = SecurityAgentState(
        repo_url="https://github.com/org/repo.git",
        repo_name="repo",
        work_dir="/tmp/dummy",
        is_verified=result["is_verified"],
        sandbox_skipped=result["sandbox_skipped"],
        retry_count=0,
        max_retries=3
    )
    assert route_sandbox_result(agent_state) == "reflection_and_retry"


@pytest.mark.asyncio
async def test_patch_generation_bundled_stacked_patches_and_dedup(tmp_path):
    from unittest.mock import AsyncMock
    nodes = SecurityAgentNodes()

    pkg_json = tmp_path / "package.json"
    pkg_json.write_text('{\n  "dependencies": {\n    "tar": "6.1.11",\n    "nanoid": "3.3.7"\n  }\n}\n')

    app_js = tmp_path / "app.js"
    app_js.write_text('const html = userInput;\nrender(html);\n')

    async def fake_patch(file_path, file_content, vuln_id, vuln_description, fixed_version=None, test_failure_stderr=None):
        if vuln_id == "CVE-2026-0001":
            return f"```json\n{file_content.replace('6.1.11', '6.2.1')}\n```"
        if vuln_id == "CVE-2026-0002":
            return f"```json\n{file_content.replace('3.3.7', '3.3.8')}\n```"
        if vuln_id == "semgrep.xss":
            return "```javascript\nconst html = sanitize(userInput);\nrender(html);\n```"
        return file_content

    nodes.llm.generate_code_patch = AsyncMock(side_effect=fake_patch)

    vulns = [
        {"vuln_id": "CVE-2026-0001", "source": "trivy", "severity": "HIGH", "target_file": "yarn.lock", "package_name": "tar", "description": "tar issue"},
        # Duplicate finding of CVE-2026-0001 -> should be deduplicated
        {"vuln_id": "CVE-2026-0001", "source": "trivy", "severity": "HIGH", "target_file": "yarn.lock", "package_name": "tar", "description": "tar issue"},
        {"vuln_id": "CVE-2026-0002", "source": "trivy", "severity": "HIGH", "target_file": "package.json", "package_name": "nanoid", "description": "nanoid issue"},
        {"vuln_id": "semgrep.xss", "source": "semgrep", "severity": "CRITICAL", "target_file": "app.js", "description": "xss issue"},
    ]

    result = await nodes.patch_generation_node({
        "work_dir": str(tmp_path),
        "detected_vulns": vulns,
        "active_vuln": vulns[0]
    })

    assert result.get("error_message") is None
    assert nodes.llm.generate_code_patch.call_count == 3
    assert len(result["remediated_vulns"]) == 3

    final_pkg = pkg_json.read_text()
    assert '"tar": "6.2.1"' in final_pkg
    assert '"nanoid": "3.3.8"' in final_pkg
    assert "sanitize(userInput)" in app_js.read_text()
    assert "a/package.json" in result["generated_diff"]
    assert "a/app.js" in result["generated_diff"]


@pytest.mark.asyncio
async def test_pr_delivery_bundled_branch_and_title(tmp_path):
    from unittest.mock import AsyncMock
    nodes = SecurityAgentNodes()
    nodes.github.create_pull_request = AsyncMock(return_value="https://github.com/org/repo/pull/99")

    v1 = VulnerabilityItem(vuln_id="CVE-2026-0001", source="trivy", severity="HIGH", target_file="package.json", description="d1")
    v2 = VulnerabilityItem(vuln_id="CVE-2026-0002", source="semgrep", severity="CRITICAL", target_file="app.js", description="d2")

    res = await nodes.pr_delivery_node({
        "run_id": "run-abc123",
        "repo_url": "https://github.com/org/repo.git",
        "repo_name": "repo",
        "target_branch": "main",
        "work_dir": str(tmp_path),
        "active_vuln": v1,
        "remediated_vulns": [v1, v2],
        "generated_diff": "--- a/app.js\n+++ b/app.js"
    })

    assert res["pr_url"] == "https://github.com/org/repo/pull/99"
    call_kwargs = nodes.github.create_pull_request.call_args.kwargs
    assert call_kwargs["head_branch"] == "fix/security-batch-run-abc123"
    assert "2 vulnerabilities" in call_kwargs["title"]
    assert "Autonomous Security Remediation Batch (2 Issues)" in call_kwargs["body"]


@pytest.mark.asyncio
async def test_sandbox_verification_routes_stage1_registry_error_to_reflection():
    from unittest.mock import AsyncMock
    from src.sandbox.docker_runner import TestRunResult

    nodes = SecurityAgentNodes()
    nodes.sandbox.run_tests = AsyncMock(return_value=TestRunResult(
        passed=False,
        exit_code=1,
        stdout="",
        stderr="[Stage 1 Dependency Install Failed]\nnpm error 404 Not Found - badpkg@99.99.99",
        stage_failed="stage1_install",
        verification_mode="test",
    ))

    result = await nodes.sandbox_verification_node({
        "work_dir": "/tmp/dummy",
        "retry_count": 0,
        "max_retries": 3,
    })

    # "404 Not Found" during Stage 1 must NOT trigger missing-runner bypass
    assert result["is_verified"] is False
    assert result["sandbox_skipped"] is False


@pytest.mark.asyncio
async def test_sandbox_verification_stage2_not_found_error_is_not_falsely_verified():
    from unittest.mock import AsyncMock
    from src.sandbox.docker_runner import TestRunResult

    nodes = SecurityAgentNodes()
    nodes.sandbox.run_tests = AsyncMock(return_value=TestRunResult(
        passed=False,
        exit_code=1,
        stdout="FAILED tests/test_api.py::test_home",
        stderr="AssertionError: HTTP 404 Not Found (config file not found)",
        stage_failed="stage2_verify",
        verification_mode="test",
    ))

    result = await nodes.sandbox_verification_node({
        "work_dir": "/tmp/dummy",
        "retry_count": 0,
        "max_retries": 3,
    })

    assert result["is_verified"] is False
    assert result["sandbox_skipped"] is False


@pytest.mark.asyncio
async def test_patch_generation_blocks_path_traversal_target_file(tmp_path):
    from unittest.mock import AsyncMock

    outside_file = tmp_path.parent / "outside_secret.txt"
    outside_file.write_text("do-not-touch")
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()

    nodes = SecurityAgentNodes()
    nodes.llm.generate_code_patch = AsyncMock(return_value="```text\noverwritten\n```")

    result = await nodes.patch_generation_node({
        "work_dir": str(repo_dir),
        "active_vuln": {
            "vuln_id": "semgrep.traversal",
            "source": "semgrep",
            "severity": "HIGH",
            "target_file": "../outside_secret.txt",
            "description": "traversal test",
        },
    })

    assert result.get("remediated_vulns") == []
    assert "outside work_dir" in (result.get("error_message") or "")
    assert outside_file.read_text() == "do-not-touch"
    nodes.llm.generate_code_patch.assert_not_awaited()


def test_scrub_secrets_redacts_tokens():
    from src.graph.nodes import _scrub_secrets
    raw = "fatal: repository 'https://x-access-token:ghp_secret1234567890@github.com/org/repo.git/' not found"
    cleaned = _scrub_secrets(raw, ["ghp_secret1234567890"])
    assert "ghp_secret1234567890" not in cleaned
    assert "[REDACTED]" in cleaned


