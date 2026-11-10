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

