import pytest
from src.schemas.state import SecurityAgentState, VulnerabilityItem, SeverityLevel, ScannerSource


def test_security_agent_state_initialization():
    state = SecurityAgentState(
        repo_url="https://github.com/example/vulnerable-app.git",
        repo_name="vulnerable-app",
        target_branch="main",
        work_dir="/app/workspace/vulnerable-app"
    )

    assert state.repo_name == "vulnerable-app"
    assert state.retry_count == 0
    assert state.max_retries == 3
    assert not state.is_verified
    assert not state.sandbox_skipped
    assert not state.human_approved
    assert len(state.detected_vulns) == 0
    assert len(state.remediated_vulns) == 0


def test_security_agent_state_workflow_progression():
    vuln = VulnerabilityItem(
        vuln_id="CVE-2024-21538",
        source=ScannerSource.TRIVY.value,
        severity=SeverityLevel.HIGH.value,
        target_file="package.json",
        description="Predictable ID",
        package_name="nanoid",
        installed_version="3.3.7",
        fixed_version="3.3.8"
    )

    state = SecurityAgentState(
        repo_url="https://github.com/example/vulnerable-app.git",
        repo_name="vulnerable-app",
        work_dir="/tmp/repo",
        detected_vulns=[vuln]
    )

    assert len(state.detected_vulns) == 1
    state.active_vuln = state.detected_vulns[0]
    state.generated_diff = "--- package.json\n+++ package.json\n- \"nanoid\": \"3.3.7\"\n+ \"nanoid\": \"3.3.8\""
    state.is_verified = True
    state.human_approved = True
    state.pr_url = "https://github.com/example/vulnerable-app/pull/42"

    assert state.active_vuln.vuln_id == "CVE-2024-21538"
    assert state.is_verified is True
    assert state.pr_url == "https://github.com/example/vulnerable-app/pull/42"
