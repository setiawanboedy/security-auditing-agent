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




