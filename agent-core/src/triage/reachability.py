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

    PHP_NAMESPACE_MAP = {
        "laravel/framework": ["Illuminate", "Laravel"],
        "livewire/livewire": ["Livewire"],
        "guzzlehttp/guzzle": ["GuzzleHttp"],
        "guzzlehttp/psr7": ["GuzzleHttp\\Psr7"],
        "league/commonmark": ["League\\CommonMark", "CommonMark"],
        "symfony/http-foundation": ["Symfony\\Component\\HttpFoundation", "HttpFoundation"],
        "symfony/mailer": ["Symfony\\Component\\Mailer"],
        "symfony/mime": ["Symfony\\Component\\Mime"],
        "symfony/console": ["Symfony\\Component\\Console"],
        "symfony/routing": ["Symfony\\Component\\Routing"],
        "monolog/monolog": ["Monolog"],
    }

    def search_package_references(self, work_dir: str, package_name: str) -> List[Tuple[str, str]]:
        """Search repository source files and root manifests for imports or usage of package_name.
        Returns a list of (file_path, matching_line).
        """
        if not package_name:
            return []

        work_path = Path(work_dir)
        references: List[Tuple[str, str]] = []
        pkg_escaped = re.escape(package_name)
        pkg_lower = package_name.lower()

        # 1. Direct manifest check: if declared directly in root manifest, it is an active dependency
        composer_path = work_path / "composer.json"
        if composer_path.exists():
            try:
                import json
                c_data = json.loads(composer_path.read_text(encoding="utf-8", errors="ignore"))
                reqs = c_data.get("require", {})
                reqs_dev = c_data.get("require-dev", {})
                if package_name in reqs:
                    references.append(("composer.json", f"Direct requirement in composer.json: '{package_name}': '{reqs[package_name]}'"))
                elif package_name in reqs_dev:
                    references.append(("composer.json", f"Dev requirement in composer.json: '{package_name}'"))
            except Exception as me:
                logger.debug(f"Could not check composer.json: {me}")

        pkg_json_path = work_path / "package.json"
        if pkg_json_path.exists():
            try:
                import json
                p_data = json.loads(pkg_json_path.read_text(encoding="utf-8", errors="ignore"))
                deps = p_data.get("dependencies", {})
                dev_deps = p_data.get("devDependencies", {})
                if package_name in deps:
                    references.append(("package.json", f"Direct dependency in package.json: '{package_name}': '{deps[package_name]}'"))
                elif package_name in dev_deps:
                    references.append(("package.json", f"Dev dependency in package.json: '{package_name}'"))
            except Exception as me:
                logger.debug(f"Could not check package.json: {me}")

        req_txt_path = work_path / "requirements.txt"
        if req_txt_path.exists():
            try:
                content = req_txt_path.read_text(encoding="utf-8", errors="ignore")
                if re.search(rf"^\s*{pkg_escaped}(?:[=<>~!]|\[|$)", content, re.MULTILINE | re.IGNORECASE):
                    references.append(("requirements.txt", f"Direct dependency in requirements.txt: {package_name}"))
            except Exception as me:
                logger.debug(f"Could not check requirements.txt: {me}")

        # 2. Source code AST/regex patterns covering JS/TS, Python, Go, Java, PHP
        patterns = [
            # JS/TS: require('pkg'), import 'pkg', import ... from 'pkg'
            re.compile(rf"(?:import|require|from)\s*\(?['\"]{pkg_escaped}(?:/.*)?['\"]"),
            # Python: import pkg, from pkg import ...
            re.compile(rf"(?:import|from)\s+{pkg_escaped}(?:[\s\.]|$)"),
            # Go: "github.com/.../pkg" or "pkg"
            re.compile(rf"\"(?:[\w\.\-/]+/)?{pkg_escaped}\""),
        ]

        # PHP-specific namespace patterns
        php_patterns = []
        if pkg_lower in self.PHP_NAMESPACE_MAP:
            for ns in self.PHP_NAMESPACE_MAP[pkg_lower]:
                ns_esc = re.escape(ns)
                php_patterns.append(re.compile(rf"(?:use\s+.*?\b{ns_esc}\b|\\{ns_esc}\b|@{ns_esc.lower()}\b)", re.IGNORECASE))
        elif "/" in package_name:
            vendor, name = package_name.split("/", 1)
            v_esc = re.escape(vendor.replace("-", "").replace("_", ""))
            n_esc = re.escape(name.replace("-", "").replace("_", ""))
            php_patterns.append(re.compile(rf"use\s+.*?\b(?:{v_esc}|{n_esc})\b", re.IGNORECASE))

        ignored_dirs = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", "storage"}

        for root, dirs, files in os.walk(work_path):
            dirs[:] = [d for d in dirs if d not in ignored_dirs]
            for file in files:
                file_path = Path(root) / file
                suffix = file_path.suffix.lower()
                is_php = suffix in {".php", ".phtml"} or file_path.name.endswith(".blade.php")
                # Only inspect source code extensions
                if suffix not in {".js", ".ts", ".jsx", ".tsx", ".py", ".go", ".java", ".rb", ".php"} and not is_php:
                    continue

                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line_idx, line in enumerate(f, 1):
                            line_str = line.strip()
                            matched = any(p.search(line_str) for p in patterns)
                            if not matched and is_php and php_patterns:
                                matched = any(p.search(line_str) for p in php_patterns)

                            if matched:
                                rel_path = str(file_path.relative_to(work_path))
                                references.append((rel_path, f"L{line_idx}: {line_str}"))
                                if len(references) >= 15:
                                    return references
                except Exception as e:
                    logger.debug(f"Could not read {file_path}: {e}")

        return references

    @staticmethod
    def _parse_reachability_response(raw: str) -> Optional[bool]:
        """Parse JSON reachability response strictly instead of naive substring matching."""
        if not raw:
            return None

        import json
        candidates = [raw.strip()]
        fenced = re.findall(r"```(?:json)?\s*([\s\S]*?)```", raw, re.IGNORECASE)
        candidates.extend(c.strip() for c in fenced if c.strip())
        obj_match = re.search(r"\{[\s\S]*\}", raw)
        if obj_match:
            candidates.append(obj_match.group(0).strip())

        for candidate in candidates:
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict) and isinstance(parsed.get("is_reachable"), bool):
                    return parsed["is_reachable"]
            except Exception:
                continue

        # Strict key-value regex fallback when model emits slightly malformed JSON
        strict_match = re.search(r'"is_reachable"\s*:\s*(true|false)\b', raw, re.IGNORECASE)
        if strict_match:
            return strict_match.group(1).lower() == "true"
        return None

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
                parsed_reachable = self._parse_reachability_response(raw)
                if parsed_reachable is not None:
                    vuln.is_reachable = parsed_reachable
                    return parsed_reachable
                logger.warning("LLM reachability response was not valid JSON; falling back to static detection.")
            except Exception as e:
                logger.warning(f"LLM reachability check failed, falling back to static detection: {e}")

        # Fallback: if references were found, mark as reachable
        vuln.is_reachable = True
        return True
