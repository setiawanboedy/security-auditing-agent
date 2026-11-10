import os
import re
import logging
from pathlib import Path
from typing import List, Tuple, Optional

from ..schemas.state import VulnerabilityItem, ScannerSource
from ..llm.client import LiteLLMClient

logger = logging.getLogger(__name__)


class ReachabilityAnalyzer:
    """Analyzes whether a vulnerable dependency or code path is reachable in the repository."""

    def __init__(self, llm_client: Optional[LiteLLMClient] = None):
        self.llm = llm_client

    def search_package_references(self, work_dir: str, package_name: str) -> List[Tuple[str, str]]:
        """Search repository source files for imports or usage of package_name.
        Returns a list of (file_path, matching_line).
        """
        if not package_name:
            return []

        work_path = Path(work_dir)
        references: List[Tuple[str, str]] = []
        pkg_escaped = re.escape(package_name)

        # Regex patterns covering JS/TS, Python, Go, Java
        patterns = [
            # JS/TS: require('pkg'), import 'pkg', import ... from 'pkg'
            re.compile(rf"(?:import|require|from)\s*\(?['\"]{pkg_escaped}(?:/.*)?['\"]"),
            # Python: import pkg, from pkg import ...
            re.compile(rf"(?:import|from)\s+{pkg_escaped}(?:[\s\.]|$)"),
            # Go: "github.com/.../pkg" or "pkg"
            re.compile(rf"\"(?:[\w\.\-/]+/)?{pkg_escaped}\""),
        ]

        ignored_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}

        for root, dirs, files in os.walk(work_path):
            dirs[:] = [d for d in dirs if d not in ignored_dirs]
            for file in files:
                file_path = Path(root) / file
                # Only inspect source code extensions
                if file_path.suffix.lower() not in {".js", ".ts", ".jsx", ".tsx", ".py", ".go", ".java", ".rb", ".php"}:
                    continue

                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line_idx, line in enumerate(f, 1):
                            line_str = line.strip()
                            if any(p.search(line_str) for p in patterns):
                                rel_path = str(file_path.relative_to(work_path))
                                references.append((rel_path, f"L{line_idx}: {line_str}"))
                                if len(references) >= 15:
                                    return references
                except Exception as e:
                    logger.debug(f"Could not read {file_path}: {e}")

        return references

    async def evaluate_vulnerability(self, work_dir: str, vuln: VulnerabilityItem) -> bool:
        """Evaluate if the vulnerability is reachable in the codebase."""
        # SAST findings (Semgrep) are already directly within repository source code
        if vuln.source == ScannerSource.SEMGREP.value:
            vuln.is_reachable = True
            return True

        # SCA findings (Trivy) need reachability analysis
        if not vuln.package_name:
            vuln.is_reachable = False
            return False

        refs = self.search_package_references(work_dir, vuln.package_name)
        if not refs:
            # Package declared in lockfile/manifest but never imported in source code
            logger.info(f"Package {vuln.package_name} ({vuln.vuln_id}) is not referenced in source code.")
            vuln.is_reachable = False
            return False

        # If LLM client is available, verify reachability context
        if self.llm:
            try:
                snippets = [f"{path} -> {line}" for path, line in refs[:5]]
                res = await self.llm.check_reachability(vuln.package_name, vuln.description, snippets)
                raw = res.get("raw", "")
                is_reachable = "true" in raw.lower()
                vuln.is_reachable = is_reachable
                return is_reachable
            except Exception as e:
                logger.warning(f"LLM reachability check failed, falling back to static detection: {e}")

        # Fallback: if references were found, mark as reachable
        vuln.is_reachable = True
        return True
