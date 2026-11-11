import os
import re
import httpx
import logging
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from pathlib import Path

from ..config import settings

logger = logging.getLogger(__name__)

github_router = APIRouter(prefix="/api/github", tags=["github"])


class ConnectTokenRequest(BaseModel):
    token: str


def _get_active_token() -> Optional[str]:
    return getattr(settings, "github_token", None) or os.environ.get("GITHUB_TOKEN")


@github_router.get("/status")
async def get_github_status() -> Dict[str, Any]:
    """Check if GitHub integration is connected and return authenticated user profile."""
    token = _get_active_token()
    if not token or token == "ghp_your_github_token_here":
        return {
            "connected": False,
            "message": "No GitHub Personal Access Token configured."
        }

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "Autonomous-Security-Bot"
    }

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            res = await client.get("https://api.github.com/user", headers=headers)
            if res.status_code == 200:
                data = res.json()
                return {
                    "connected": True,
                    "username": data.get("login"),
                    "name": data.get("name"),
                    "avatar_url": data.get("avatar_url"),
                    "html_url": data.get("html_url"),
                    "public_repos": data.get("public_repos", 0),
                    "total_private_repos": data.get("total_private_repos", 0)
                }
            elif res.status_code == 401:
                return {
                    "connected": False,
                    "error": "GitHub Token is invalid or expired (401 Unauthorized)."
                }
            else:
                return {
                    "connected": False,
                    "error": f"GitHub API returned error: HTTP {res.status_code}"
                }
    except Exception as e:
        logger.warning(f"Failed to verify GitHub token: {e}")
        return {
            "connected": False,
            "error": f"Connection check failed: {str(e)}"
        }


@github_router.post("/connect")
async def connect_github_token(req: ConnectTokenRequest) -> Dict[str, Any]:
    """Validate and connect GitHub Personal Access Token."""
    token = req.token.strip()
    if not token:
        raise HTTPException(status_code=400, detail="Token cannot be empty.")

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "Autonomous-Security-Bot"
    }

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            res = await client.get("https://api.github.com/user", headers=headers)
            if res.status_code != 200:
                raise HTTPException(
                    status_code=400,
                    detail="Invalid GitHub Token or insufficient permissions."
                )
            user_data = res.json()
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to communicate with GitHub API: {e}")

    # Save to runtime settings
    settings.github_token = token
    os.environ["GITHUB_TOKEN"] = token

    # Save to .env if file exists in workspace
    for env_path in [Path(".env"), Path("/app/.env"), Path("../.env"), Path("/opt/agent-core/.env")]:
        if env_path.exists():
            try:
                content = env_path.read_text(encoding="utf-8")
                if re.search(r"^GITHUB_TOKEN=.*$", content, flags=re.MULTILINE):
                    new_content = re.sub(r"^GITHUB_TOKEN=.*$", f"GITHUB_TOKEN={token}", content, flags=re.MULTILINE)
                else:
                    new_content = content + f"\nGITHUB_TOKEN={token}\n"
                env_path.write_text(new_content, encoding="utf-8")
                logger.info(f"Updated GITHUB_TOKEN in {env_path}")
                break
            except Exception as e:
                logger.warning(f"Could not persist token to {env_path}: {e}")

    return {
        "status": "connected",
        "message": f"Successfully connected as @{user_data.get('login')}",
        "user": {
            "username": user_data.get("login"),
            "name": user_data.get("name"),
            "avatar_url": user_data.get("avatar_url"),
            "html_url": user_data.get("html_url")
        }
    }


@github_router.post("/disconnect")
async def disconnect_github() -> Dict[str, Any]:
    """Disconnect active GitHub session."""
    settings.github_token = None
    if "GITHUB_TOKEN" in os.environ:
        del os.environ["GITHUB_TOKEN"]
    return {
        "status": "disconnected",
        "message": "GitHub connection removed."
    }


@github_router.get("/repos")
async def list_github_repositories() -> List[Dict[str, Any]]:
    """Fetch repositories accessible by the connected GitHub user."""
    token = _get_active_token()
    if not token or token == "ghp_your_github_token_here":
        return []

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "Autonomous-Security-Bot"
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            res = await client.get(
                "https://api.github.com/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator",
                headers=headers
            )
            if res.status_code != 200:
                logger.warning(f"Failed to fetch user repos (HTTP {res.status_code}): {res.text}")
                return []
            repos = res.json()
            return [
                {
                    "id": r.get("id"),
                    "name": r.get("name"),
                    "full_name": r.get("full_name"),
                    "html_url": r.get("html_url"),
                    "clone_url": r.get("clone_url"),
                    "default_branch": r.get("default_branch", "main"),
                    "private": r.get("private", False),
                    "description": r.get("description"),
                    "language": r.get("language")
                }
                for r in repos
            ]
    except Exception as e:
        logger.warning(f"Error listing GitHub repositories: {e}")
        return []

