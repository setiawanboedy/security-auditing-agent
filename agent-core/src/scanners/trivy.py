import asyncio
import json
import logging
import shutil
from typing import List, Union, Dict, Any

from .base import BaseScanner
from ..config import settings
from ..schemas.state import VulnerabilityItem, SeverityLevel, ScannerSource

logger = logging.getLogger(__name__)


class TrivyScanner(BaseScanner):
    """SCA Scanner implementation using Aqua Security Trivy CLI."""

    ALLOWED_SEVERITIES = {SeverityLevel.CRITICAL.value, SeverityLevel.HIGH.value}

    def __init__(self, cli_path: str = "trivy", timeout_seconds: int | None = None):
        self.cli_path = cli_path
        self.timeout_seconds = timeout_seconds or settings.scanner_timeout_seconds

    def parse_report(self, raw_report: Union[str, Dict[str, Any]]) -> List[VulnerabilityItem]:
        """Parse Trivy JSON scan output and extract HIGH and CRITICAL vulnerabilities."""
        if isinstance(raw_report, str):
            try:
                data = json.loads(raw_report)
            except json.JSONDecodeError as e:
                logger.error(f"Failed to decode Trivy JSON output: {e}")
                return []
        elif isinstance(raw_report, dict):
            data = raw_report
        else:
            return []

        results = data.get("Results", [])
        if not results:
            return []

        vulnerabilities: List[VulnerabilityItem] = []

        for target_result in results:
            target_file = target_result.get("Target", "unknown")
            vuln_list = target_result.get("Vulnerabilities", [])
            if not vuln_list:
                continue

            for vuln in vuln_list:
                severity = (vuln.get("Severity") or SeverityLevel.UNKNOWN.value).upper()
                if severity not in self.ALLOWED_SEVERITIES:
                    continue

                vuln_id = vuln.get("VulnerabilityID") or "UNKNOWN_CVE"
                pkg_name = vuln.get("PkgName")
                installed_ver = vuln.get("InstalledVersion")
                fixed_ver = vuln.get("FixedVersion")
                desc = vuln.get("Title") or vuln.get("Description") or "No description provided"

                vulnerabilities.append(
                    VulnerabilityItem(
                        vuln_id=vuln_id,
                        source=ScannerSource.TRIVY.value,
                        severity=severity,
                        target_file=target_file,
                        description=desc.strip(),
                        package_name=pkg_name,
                        installed_version=installed_ver,
                        fixed_version=fixed_ver,
                        is_reachable=False
                    )
                )

        return vulnerabilities

    async def scan(self, target_dir: str) -> List[VulnerabilityItem]:
        """Run `trivy fs` on the target directory and return parsed findings."""
        if not shutil.which(self.cli_path):
            raise FileNotFoundError(f"Trivy binary not found in PATH: {self.cli_path}")

        cmd = [
            self.cli_path,
            "fs",
            "--format", "json",
            "--severity", "HIGH,CRITICAL",
            "--scanners", "vuln",
            target_dir
        ]

        logger.info(f"Running Trivy scan: {' '.join(cmd)}")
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
            raise RuntimeError(f"Trivy scan timed out after {self.timeout_seconds}s")
        except asyncio.CancelledError:
            try:
                process.kill()
                await process.wait()
            except Exception:
                pass
            raise

        if process.returncode != 0:
            err_msg = stderr.decode().strip()
            logger.error(f"Trivy scan failed (exit code {process.returncode}): {err_msg}")
            # Even with non-zero exit, some versions write json to stdout
            if not stdout:
                raise RuntimeError(f"Trivy execution error: {err_msg}")

        return self.parse_report(stdout.decode())

