import os
import tempfile
import pytest
from src.triage.reachability import ReachabilityAnalyzer
from src.schemas.state import VulnerabilityItem, ScannerSource, SeverityLevel


def test_reachability_detects_imported_package():
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create a sample js file that imports 'nanoid'
        src_file = os.path.join(tmpdir, "app.js")
        with open(src_file, "w") as f:
            f.write("import { nanoid } from 'nanoid';\nconst id = nanoid();\n")

        analyzer = ReachabilityAnalyzer()
        refs = analyzer.search_package_references(tmpdir, "nanoid")

        assert len(refs) == 1
        assert "app.js" in refs[0][0]
        assert "nanoid" in refs[0][1]


def test_reachability_ignores_dead_dependency():
    with tempfile.TemporaryDirectory() as tmpdir:
        # Codebase only uses express, not lodash
        src_file = os.path.join(tmpdir, "server.js")
        with open(src_file, "w") as f:
            f.write("const express = require('express');\nconst app = express();\n")

        analyzer = ReachabilityAnalyzer()
        refs = analyzer.search_package_references(tmpdir, "lodash")

        assert len(refs) == 0


@pytest.mark.asyncio
async def test_reachability_evaluates_semgrep_directly():
    analyzer = ReachabilityAnalyzer()
    semgrep_vuln = VulnerabilityItem(
        vuln_id="semgrep.sql-injection",
        source=ScannerSource.SEMGREP.value,
        severity=SeverityLevel.CRITICAL.value,
        target_file="routes/users.js",
        description="SQLi detected"
    )

    is_reachable = await analyzer.evaluate_vulnerability("/mock/dir", semgrep_vuln)
    assert is_reachable is True
    assert semgrep_vuln.is_reachable is True

