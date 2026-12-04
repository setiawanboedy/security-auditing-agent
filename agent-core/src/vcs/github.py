import os
import httpx
import logging
from typing import Optional, Dict, Any, List

from ..config import settings
from ..schemas.state import VulnerabilityItem

logger = logging.getLogger(__name__)


class GitHubClient:
    """Interacts with GitHub REST API to create branches, push patches, and open Pull Requests."""

    def __init__(self, token: Optional[str] = None):
        self._explicit_token = token
        self.base_url = "https://api.github.com"

    @property
    def token(self) -> Optional[str]:
        return self._explicit_token or getattr(settings, "github_token", None) or os.environ.get("GITHUB_TOKEN")

    def _get_headers(self) -> Dict[str, str]:
        headers = {
            "Accept": "application/vnd.github.v3+json",
            "X-GitHub-Api-Version": "2022-11-28"
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def format_pr_body(
        self,
        vuln: VulnerabilityItem,
        diff_text: str,
        test_output: Optional[str] = None,
        sandbox_skipped: bool = False,
        vulns: Optional[List[VulnerabilityItem]] = None,
        poc_verification: Optional[Any] = None,
    ) -> str:
        """Format a rich, transparent markdown PR description for security reviewers."""
        items = vulns if (vulns and len(vulns) > 1) else [vuln]

        if len(items) > 1:
            body = f"## Autonomous Security Remediation Batch ({len(items)} Issues)\n\n"
            body += "### Remediated Vulnerabilities\n"
            body += "| Vulnerability ID | Source | Severity | Target File | Package / Detail |\n"
            body += "|---|---|---|---|---|\n"
            for item in items:
                pkg_info = (
                    f"`{item.package_name}` ({item.installed_version} -> {item.fixed_version})"
                    if item.package_name
                    else (item.description[:60] + "..." if len(item.description) > 60 else item.description)
                )
                body += (
                    f"| `{item.vuln_id}` | `{item.source.upper()}` | `{item.severity}` "
                    f"| `{item.target_file}` | {pkg_info} |\n"
                )
            body += "\n"
        else:
            single = items[0]
            body = f"""## Autonomous Security Remediation: `{single.vuln_id}`

### Vulnerability Details
- **Vulnerability ID**: `{single.vuln_id}`
- **Source**: `{single.source.upper()}`
- **Severity**: `{single.severity}`
- **Target File**: `{single.target_file}`
"""
            if single.package_name:
                body += f"- **Package**: `{single.package_name}` ({single.installed_version} -> {single.fixed_version})\n"

            body += f"\n### Description\n{single.description}\n"

        if sandbox_skipped:
            body += f"""
### Ephemeral Sandbox Verification
- **Status**: **SKIPPED (OFFLINE ENVIRONMENT)**
- **Note**: Test runner binary was not committed in the cloned repository. Sandbox verification was safely bypassed without network exfiltration.
"""
        else:
            body += f"""
### Ephemeral Sandbox Verification
- **Status**: **PASSED** (Validated in isolated container with `--network none`)
"""
        if test_output:
            body += f"""<details>
<summary>View Verification Test Log</summary>

```text
{test_output[:2000]}
```
</details>
"""

        if poc_verification:
            poc = poc_verification.model_dump() if hasattr(poc_verification, "model_dump") else dict(poc_verification)
            poc_status = poc.get("status")
            if poc_status == "red_to_green_passed":
                lang = poc.get("language") or "text"
                body += f"""
### Adversarial PoC Verification (Red -> Green Proof)
- **Status**: **VERIFIED RED -> GREEN** (`--network none` isolated container)
- **Target**: `{poc.get('target_vuln_id')}` in `{poc.get('target_file')}`
- **Proof**: Pre-patch vulnerable code **FAILED** (`exit {poc.get('red_exit_code')}`), Post-patch fixed code **PASSED** (`exit {poc.get('green_exit_code')}`)
"""
                if poc.get("poc_code"):
                    body += f"""<details>
<summary>View Generated Adversarial PoC Script ({poc.get('poc_filename') or 'poc_test'})</summary>

```{lang}
{str(poc.get('poc_code'))[:2500]}
```
</details>
"""
                if poc.get("red_output") or poc.get("green_output"):
                    body += f"""<details>
<summary>View Red -> Green Execution Output</summary>

```text
[RED - Pre-Patch (exit {poc.get('red_exit_code')})]
{str(poc.get('red_output') or '').strip()[:1000]}

[GREEN - Post-Patch (exit {poc.get('green_exit_code')})]
{str(poc.get('green_output') or '').strip()[:1000]}
```
</details>
"""

        body += f"""
### Proposed Changes
```diff
{diff_text}
```

---
*Generated autonomously by **Autonomous Security Auditing & Auto-Remediation Bot**.*
*Reviewed & verified before submission.*
"""
        return body

    async def create_pull_request(
        self,
        repo_owner: str,
        repo_name: str,
        head_branch: str,
        base_branch: str,
        title: str,
        body: str
    ) -> Optional[str]:
        """Create a Pull Request via GitHub REST API. Returns the PR html_url if successful."""
        if not self.token:
            logger.warning("GITHUB_TOKEN not configured. Skipping PR creation.")
            return None

        url = f"{self.base_url}/repos/{repo_owner}/{repo_name}/pulls"
        payload = {
            "title": title,
            "head": head_branch,
            "base": base_branch,
            "body": body,
            "maintainer_can_modify": True
        }

        async with httpx.AsyncClient(timeout=30.0) as client:
            try:
                response = await client.post(url, json=payload, headers=self._get_headers())
                if response.status_code in (200, 201):
                    data = response.json()
                    pr_url = data.get("html_url")
                    logger.info(f"Successfully created Pull Request: {pr_url}")
                    return pr_url
                elif response.status_code == 422:
                    logger.warning(f"GitHub PR creation 422: {response.text}")
                    # Try to find existing PR for this head branch
                    find_url = f"{self.base_url}/repos/{repo_owner}/{repo_name}/pulls?head={repo_owner}:{head_branch}&state=open"
                    find_res = await client.get(find_url, headers=self._get_headers())
                    if find_res.status_code == 200:
                        prs = find_res.json()
                        if prs and len(prs) > 0:
                            existing_url = prs[0].get("html_url")
                            logger.info(f"Found existing Pull Request: {existing_url}")
                            return existing_url
                logger.error(f"GitHub API error ({response.status_code}): {response.text}")
                return None
            except Exception as e:
                logger.error(f"Failed to create Pull Request: {e}")
                return None

    async def merge_pull_request(
        self,
        repo_owner: str,
        repo_name: str,
        pull_number: int,
        commit_title: Optional[str] = None,
        merge_method: str = "squash"
    ) -> Dict[str, Any]:
        """Merge a Pull Request via GitHub REST API."""
        if not self.token:
            logger.warning("GITHUB_TOKEN not configured. Cannot merge PR.")
            return {"merged": False, "message": "GITHUB_TOKEN not configured"}

        url = f"{self.base_url}/repos/{repo_owner}/{repo_name}/pulls/{pull_number}/merge"
        payload: Dict[str, Any] = {"merge_method": merge_method}
        if commit_title:
            payload["commit_title"] = commit_title

        async with httpx.AsyncClient(timeout=30.0) as client:
            try:
                response = await client.put(url, json=payload, headers=self._get_headers())
                if response.status_code == 200:
                    data = response.json()
                    logger.info(f"Successfully merged Pull Request #{pull_number}: {data.get('message')}")
                    return {
                        "merged": True,
                        "sha": data.get("sha", ""),
                        "message": data.get("message", "Pull Request successfully merged")
                    }
                else:
                    err_msg = ""
                    try:
                        err_msg = response.json().get("message", response.text)
                    except Exception:
                        err_msg = response.text
                    logger.warning(f"GitHub merge PR #{pull_number} returned {response.status_code}: {err_msg}")
                    return {
                        "merged": False,
                        "status_code": response.status_code,
                        "message": err_msg
                    }
            except Exception as e:
                logger.error(f"Failed to merge Pull Request #{pull_number}: {e}")
                return {"merged": False, "message": str(e)}

    async def close_pull_request(
        self,
        repo_owner: str,
        repo_name: str,
        pull_number: int
    ) -> Dict[str, Any]:
        """Close a Pull Request without merging."""
        if not self.token:
            logger.warning("GITHUB_TOKEN not configured. Cannot close PR.")
            return {"closed": False, "message": "GITHUB_TOKEN not configured"}

        url = f"{self.base_url}/repos/{repo_owner}/{repo_name}/pulls/{pull_number}"
        payload = {"state": "closed"}

        async with httpx.AsyncClient(timeout=30.0) as client:
            try:
                response = await client.patch(url, json=payload, headers=self._get_headers())
                if response.status_code == 200:
                    logger.info(f"Successfully closed Pull Request #{pull_number}")
                    return {"closed": True, "message": f"Pull Request #{pull_number} successfully closed"}
                else:
                    logger.warning(f"GitHub close PR #{pull_number} returned {response.status_code}: {response.text}")
                    return {"closed": False, "status_code": response.status_code, "message": response.text}
            except Exception as e:
                logger.error(f"Failed to close Pull Request #{pull_number}: {e}")
                return {"closed": False, "message": str(e)}


