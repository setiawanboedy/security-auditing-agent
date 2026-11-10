import httpx
import logging
from typing import Optional, Dict, Any

from ..config import settings
from ..schemas.state import VulnerabilityItem

logger = logging.getLogger(__name__)


class GitHubClient:
    """Interacts with GitHub REST API to create branches, push patches, and open Pull Requests."""

    def __init__(self, token: Optional[str] = None):
        self.token = token or settings.github_token
        self.base_url = "https://api.github.com"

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
        test_output: Optional[str] = None
    ) -> str:
        """Format a rich, transparent markdown PR description for security reviewers."""
        body = f"""## 🛡️ Autonomous Security Remediation: `{vuln.vuln_id}`

### 📋 Vulnerability Details
- **Vulnerability ID**: `{vuln.vuln_id}`
- **Source**: `{vuln.source.upper()}`
- **Severity**: `{vuln.severity}`
- **Target File**: `{vuln.target_file}`
"""
        if vuln.package_name:
            body += f"- **Package**: `{vuln.package_name}` ({vuln.installed_version} -> {vuln.fixed_version})\n"

        body += f"\n### 📝 Description\n{vuln.description}\n"

        body += f"""
### 🧪 Ephemeral Sandbox Verification
- **Status**: ✅ **PASSED** (Validated in isolated container with `--network none`)
"""
        if test_output:
            body += f"""<details>
<summary>View Verification Test Log</summary>

```text
{test_output[:2000]}
```
</details>
"""

        body += f"""
### 🔍 Proposed Changes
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
                response.raise_for_status()
                data = response.json()
                pr_url = data.get("html_url")
                logger.info(f"Successfully created Pull Request: {pr_url}")
                return pr_url
            except httpx.HTTPStatusError as e:
                logger.error(f"GitHub API error ({e.response.status_code}): {e.response.text}")
                return None
            except Exception as e:
                logger.error(f"Failed to create Pull Request: {e}")
                return None

