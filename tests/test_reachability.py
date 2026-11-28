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


def test_reachability_detects_php_composer_direct_requirement():
    with tempfile.TemporaryDirectory() as tmpdir:
        import json
        composer_file = os.path.join(tmpdir, "composer.json")
        with open(composer_file, "w") as f:
            json.dump({"require": {"laravel/framework": "^11.0", "livewire/livewire": "^3.0"}}, f)

        analyzer = ReachabilityAnalyzer()
        refs_laravel = analyzer.search_package_references(tmpdir, "laravel/framework")
        assert len(refs_laravel) >= 1
        assert "composer.json" in refs_laravel[0][0]

        refs_livewire = analyzer.search_package_references(tmpdir, "livewire/livewire")
        assert len(refs_livewire) >= 1
        assert "composer.json" in refs_livewire[0][0]


def test_reachability_detects_php_namespace_use():
    with tempfile.TemporaryDirectory() as tmpdir:
        php_file = os.path.join(tmpdir, "UserController.php")
        with open(php_file, "w") as f:
            f.write("<?php\nnamespace App\\Http\\Controllers;\nuse Illuminate\\Http\\Request;\nclass UserController {}\n")

        analyzer = ReachabilityAnalyzer()
        refs = analyzer.search_package_references(tmpdir, "laravel/framework")
        assert len(refs) >= 1
        assert "UserController.php" in refs[0][0]
        assert "Illuminate" in refs[0][1]


@pytest.mark.asyncio
async def test_reachability_llm_json_parsing_avoids_true_substring_false_positive():
    from unittest.mock import AsyncMock

    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "app.js"), "w") as f:
            f.write("import { nanoid } from 'nanoid';\n")

        mock_llm = AsyncMock()
        mock_llm.check_reachability.return_value = {
            "raw": '{"is_reachable": false, "confidence": 0.9, "reason": "It is not true that vulnerable function is called"}'
        }
        analyzer = ReachabilityAnalyzer(llm_client=mock_llm)
        vuln = VulnerabilityItem(
            vuln_id="CVE-2024-21538",
            source=ScannerSource.TRIVY.value,
            severity=SeverityLevel.HIGH.value,
            target_file="package.json",
            package_name="nanoid",
            description="Test",
        )

        is_reachable = await analyzer.evaluate_vulnerability(tmpdir, vuln)
        assert is_reachable is False
        assert vuln.is_reachable is False



