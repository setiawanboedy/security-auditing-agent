import pytest
from src.scanners.semgrep import SemgrepScanner
from src.schemas.state import SeverityLevel, ScannerSource


SAMPLE_SEMGREP_JSON = {
    "version": "1.80.0",
    "results": [
        {
            "check_id": "javascript.express.security.audit.sqli.node-sqli",
            "path": "src/controllers/userController.js",
            "start": {"line": 42, "col": 9},
            "end": {"line": 45, "col": 15},
            "extra": {
                "message": "User input directly formatted into raw SQL query without parameterization.",
                "severity": "ERROR",
                "metadata": {
                    "cwe": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"],
                    "owasp": ["A03:2021 - Injection"],
                    "impact": "CRITICAL"
                },
                "lines": "const query = `SELECT * FROM users WHERE email = '${req.body.email}'`;\nawait db.raw(query);"
            }
        },
        {
            "check_id": "python.lang.security.audit.hardcoded-password",
            "path": "app/config.py",
            "start": {"line": 15, "col": 1},
            "end": {"line": 15, "col": 35},
            "extra": {
                "message": "Hardcoded secret detected in configuration file.",
                "severity": "WARNING",
                "metadata": {
                    "impact": "HIGH"
                },
                "lines": "SECRET_KEY = 'supersecretadminpassword'"
            }
        },
        {
            "check_id": "generic.comment.todo-found",
            "path": "src/index.js",
            "start": {"line": 1, "col": 1},
            "end": {"line": 1, "col": 10},
            "extra": {
                "message": "TODO left in production code.",
                "severity": "INFO",
                "metadata": {
                    "impact": "LOW"
                },
                "lines": "// TODO: clean this up"
            }
        }
    ]
}


def test_semgrep_parser_filters_and_normalizes():
    scanner = SemgrepScanner()
    items = scanner.parse_report(SAMPLE_SEMGREP_JSON)

    assert len(items) == 2

    # Verify SQL Injection finding
    sqli = next(i for i in items if "sqli" in i.vuln_id)
    assert sqli.severity == SeverityLevel.CRITICAL.value
    assert sqli.target_file == "src/controllers/userController.js"
    assert sqli.line_start == 42
    assert sqli.line_end == 45
    assert "db.raw(query)" in (sqli.code_snippet or "")
    assert sqli.source == ScannerSource.SEMGREP.value
    assert sqli.is_reachable

    # Verify Hardcoded Password finding
    pw = next(i for i in items if "hardcoded-password" in i.vuln_id)
    assert pw.severity == SeverityLevel.HIGH.value
    assert pw.target_file == "app/config.py"
    assert pw.line_start == 15

    # Ensure INFO finding is filtered out
    assert not any("todo-found" in i.vuln_id for i in items)


def test_semgrep_parser_handles_empty_and_invalid():
    scanner = SemgrepScanner()
    assert scanner.parse_report({}) == []
    assert scanner.parse_report("malformed string") == []
    assert scanner.parse_report({"results": []}) == []
