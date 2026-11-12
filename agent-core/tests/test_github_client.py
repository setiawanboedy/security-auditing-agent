import pytest
from src.vcs.github import GitHubClient
from src.schemas.state import VulnerabilityItem, SeverityLevel, ScannerSource


def test_format_pr_body_sca():
    client = GitHubClient(token="mock_token")
    vuln = VulnerabilityItem(
        vuln_id="CVE-2024-21538",
        source=ScannerSource.TRIVY.value,
        severity=SeverityLevel.HIGH.value,
        target_file="package.json",
        description="Predictable ID generator",
        package_name="nanoid",
        installed_version="3.3.7",
        fixed_version="3.3.8"
    )

    diff = "--- a/package.json\n+++ b/package.json\n- \"nanoid\": \"3.3.7\"\n+ \"nanoid\": \"3.3.8\""
    test_log = "All 42 tests passed."

    body = client.format_pr_body(vuln, diff, test_log)

    assert "CVE-2024-21538" in body
    assert "nanoid" in body
    assert "3.3.7 -> 3.3.8" in body
    assert "All 42 tests passed." in body
    assert "--network none" in body


def test_format_pr_body_sast():
    client = GitHubClient(token="mock_token")
    vuln = VulnerabilityItem(
        vuln_id="semgrep.sql-injection",
        source=ScannerSource.SEMGREP.value,
        severity=SeverityLevel.CRITICAL.value,
        target_file="routes/users.js",
        description="SQL injection vulnerability in endpoint",
        line_start=24,
        line_end=26
    )

    diff = "--- a/routes/users.js\n+++ b/routes/users.js"
    body = client.format_pr_body(vuln, diff)

    assert "semgrep.sql-injection" in body
    assert "routes/users.js" in body
    assert "CRITICAL" in body


def test_format_pr_body_sandbox_skipped():
    client = GitHubClient(token="mock_token")
    vuln = VulnerabilityItem(
        vuln_id="CVE-2024-21538",
        source=ScannerSource.TRIVY.value,
        severity=SeverityLevel.HIGH.value,
        target_file="package.json",
        description="Predictable ID generator"
    )

    diff = "--- a/package.json\n+++ b/package.json"
    body = client.format_pr_body(vuln, diff, sandbox_skipped=True)

    assert "SKIPPED (OFFLINE ENVIRONMENT)" in body
    assert "Test runner binary was not committed" in body


