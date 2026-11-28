import asyncio
import json
import logging
import os
import shutil
from pathlib import Path
from typing import List, Union, Dict, Any, Optional

from .base import BaseScanner
from ..config import settings
from ..schemas.state import VulnerabilityItem, SeverityLevel, ScannerSource

logger = logging.getLogger(__name__)


class SemgrepScanner(BaseScanner):
    """SAST Scanner implementation using Semgrep OSS CLI."""

    SEMGREP_SEVERITY_MAP = {
        "ERROR": SeverityLevel.CRITICAL.value,
        "WARNING": SeverityLevel.HIGH.value,
        "INFO": SeverityLevel.LOW.value,
        "EXPERIMENT": SeverityLevel.LOW.value,
    }

    ALLOWED_SEVERITIES = {SeverityLevel.CRITICAL.value, SeverityLevel.HIGH.value}

    def __init__(
        self,
        cli_path: str = "semgrep",
        custom_rules_path: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
    ):
        self.cli_path = cli_path
        self.timeout_seconds = timeout_seconds or settings.scanner_timeout_seconds
        # Auto-detect default custom rules directory if not explicitly provided
        if not custom_rules_path:
            default_rule = Path(__file__).resolve().parent.parent.parent / "semgrep-rules" / "custom-security-rules.yaml"
            if default_rule.exists():
                custom_rules_path = str(default_rule)
        self.custom_rules_path = custom_rules_path

    def _normalize_severity(self, extra: Dict[str, Any]) -> str:
        """Map Semgrep severity & metadata impact to standardized CRITICAL/HIGH."""
        raw_sev = (extra.get("severity") or "INFO").upper()
        metadata = extra.get("metadata") or {}
        impact = (metadata.get("impact") or "").upper()

        if impact in ("HIGH", "CRITICAL"):
            return impact
        if raw_sev == "ERROR":
            return SeverityLevel.CRITICAL.value
        elif raw_sev == "WARNING":
            return SeverityLevel.HIGH.value
        elif raw_sev == "INFO":
            return SeverityLevel.LOW.value
        return SeverityLevel.UNKNOWN.value

    def parse_report(self, raw_report: Union[str, Dict[str, Any]]) -> List[VulnerabilityItem]:
        """Parse Semgrep JSON output and extract HIGH and CRITICAL vulnerabilities."""
        if isinstance(raw_report, str):
            try:
                data = json.loads(raw_report)
            except json.JSONDecodeError as e:
                logger.error(f"Failed to decode Semgrep JSON output: {e}")
                return []
        elif isinstance(raw_report, dict):
            data = raw_report
        else:
            return []

        results = data.get("results", [])
        if not results:
            return []

        vulnerabilities: List[VulnerabilityItem] = []

        for item in results:
            extra = item.get("extra") or {}
            normalized_sev = self._normalize_severity(extra)

            if normalized_sev not in self.ALLOWED_SEVERITIES:
                continue

            check_id = item.get("check_id") or "semgrep.rule"
            target_file = item.get("path") or "unknown"
            message = extra.get("message") or "Security vulnerability detected by Semgrep"
            lines = extra.get("lines")

            start_pos = item.get("start") or {}
            end_pos = item.get("end") or {}
            line_start = start_pos.get("line")
            line_end = end_pos.get("line")

            vulnerabilities.append(
                VulnerabilityItem(
                    vuln_id=check_id,
                    source=ScannerSource.SEMGREP.value,
                    severity=normalized_sev,
                    target_file=target_file,
                    description=message.strip(),
                    line_start=line_start,
                    line_end=line_end,
                    code_snippet=lines.strip() if lines else None,
                    is_reachable=True  # Direct AST match in repository code
                )
            )

        return vulnerabilities

    async def scan(self, target_dir: str, config: str = "auto") -> List[VulnerabilityItem]:
        """Run `semgrep scan` on target directory and return parsed findings."""
        if not shutil.which(self.cli_path):
            raise FileNotFoundError(f"Semgrep binary not found in PATH: {self.cli_path}")

        cmd = [
            self.cli_path,
            "scan",
            "--config", config
        ]

        # Include custom local rules if present
        if self.custom_rules_path and os.path.exists(self.custom_rules_path):
            cmd.extend(["--config", self.custom_rules_path])

        cmd.extend([
            "--json",
            "--quiet",
            target_dir
        ])

        logger.info(f"Running Semgrep scan: {' '.join(cmd)}")
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=self.timeout_seconds,
            )
        except asyncio.TimeoutError:
            try:
                process.kill()
                await process.wait()
            except Exception:
                pass
            raise RuntimeError(f"Semgrep scan timed out after {self.timeout_seconds}s")
        except asyncio.CancelledError:
            try:
                process.kill()
                await process.wait()
            except Exception:
                pass
            raise

        # Semgrep returns 0 on clean or findings, non-zero on fatal errors
        if process.returncode not in (0, 1) and not stdout:
            err_msg = stderr.decode().strip()
            logger.error(f"Semgrep scan failed (exit code {process.returncode}): {err_msg}")
            raise RuntimeError(f"Semgrep execution error: {err_msg}")

        return self.parse_report(stdout.decode())
