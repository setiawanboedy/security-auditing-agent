import pytest
from src.scanners.trivy import TrivyScanner
from src.schemas.state import SeverityLevel, ScannerSource


SAMPLE_TRIVY_JSON = {
    "SchemaVersion": 2,
    "CreatedAt": "2026-11-10T12:00:00Z",
    "ArtifactName": "test-repo",
    "Results": [
        {
            "Target": "package-lock.json",
            "Class": "lang-pkgs",
            "Type": "npm",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-21538",
                    "PkgName": "nanoid",
                    "InstalledVersion": "3.3.7",
                    "FixedVersion": "3.3.8",
                    "Severity": "HIGH",
                    "Title": "nanoid: predictable ID generation in non-secure environments",
                    "Description": "Nano ID prior to version 3.3.8 uses a predictable random generator.",
                    "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-21538"
                },
                {
                    "VulnerabilityID": "CVE-2024-45296",
                    "PkgName": "path-to-regexp",
                    "InstalledVersion": "0.1.7",
                    "FixedVersion": "0.1.10",
                    "Severity": "CRITICAL",
                    "Title": "path-to-regexp: Regular Expression Denial of Service",
                    "Description": "Catastrophic backtracking in path-to-regexp route parser.",
                    "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-45296"
                },
                {
                    "VulnerabilityID": "CVE-2023-12345",
                    "PkgName": "debug",
                    "InstalledVersion": "2.6.9",
                    "FixedVersion": "2.6.10",
                    "Severity": "LOW",
                    "Title": "debug: minor arbitrary command injection edge case",
                    "Description": "Low severity finding that should be ignored.",
                    "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2023-12345"
                }
            ]
        },
        {
            "Target": "requirements.txt",
            "Class": "lang-pkgs",
            "Type": "pip",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-34064",
                    "PkgName": "jinja2",
                    "InstalledVersion": "3.1.3",
                    "FixedVersion": "3.1.4",
                    "Severity": "HIGH",
                    "Title": "jinja2: HTML attribute injection",
                    "Description": "In Jinja2 XML/HTML attribute context, malicious keys can escape quotes."
                }
            ]
        }
    ]
}


def test_trivy_parser_filters_high_and_critical():
    scanner = TrivyScanner()
    items = scanner.parse_report(SAMPLE_TRIVY_JSON)

    assert len(items) == 3

    # Check first item (nanoid)
    nanoid = next(i for i in items if i.package_name == "nanoid")
    assert nanoid.vuln_id == "CVE-2024-21538"
    assert nanoid.severity == SeverityLevel.HIGH.value
    assert nanoid.installed_version == "3.3.7"
    assert nanoid.fixed_version == "3.3.8"
    assert nanoid.target_file == "package-lock.json"
    assert nanoid.source == ScannerSource.TRIVY.value
    assert not nanoid.is_reachable

    # Check critical item (path-to-regexp)
    p2r = next(i for i in items if i.package_name == "path-to-regexp")
    assert p2r.vuln_id == "CVE-2024-45296"
    assert p2r.severity == SeverityLevel.CRITICAL.value

    # Check python requirement item
    jinja = next(i for i in items if i.package_name == "jinja2")
    assert jinja.target_file == "requirements.txt"
    assert jinja.severity == SeverityLevel.HIGH.value

    # Ensure LOW finding is excluded
    assert not any(i.vuln_id == "CVE-2023-12345" for i in items)


def test_trivy_parser_handles_empty_and_invalid():
    scanner = TrivyScanner()
    assert scanner.parse_report({}) == []
    assert scanner.parse_report("invalid json") == []
    assert scanner.parse_report({"Results": []}) == []
