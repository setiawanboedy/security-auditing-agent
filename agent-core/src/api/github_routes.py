import hmac
import os
import re
import secrets
import time
import urllib.parse
import httpx
import logging
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from pathlib import Path

from ..config import settings
from .auth import (
    get_configured_auth_token,
    is_https_request,
    is_public_showcase_mode,
    is_request_admin,
)

logger = logging.getLogger(__name__)

github_router = APIRouter(prefix="/api/github", tags=["github"])

# Tracks whether connection was established via OAuth, manual token, or environment variable
ACTIVE_AUTH_METHOD: Optional[str] = None
# Prevents automatic env fallback reconnect after user explicitly disconnects
DISCONNECTED_BY_USER: bool = False

OAUTH_STATE_COOKIE_NAME = "secbot_oauth_state"
OAUTH_STATE_TTL_SECONDS = 600
_OAUTH_PENDING_STATES: Dict[str, float] = {}


def _prune_expired_oauth_states(now: Optional[float] = None) -> None:
    current = now if now is not None else time.time()
    expired = [k for k, exp in _OAUTH_PENDING_STATES.items() if exp <= current]
    for k in expired:
        _OAUTH_PENDING_STATES.pop(k, None)


def _issue_oauth_state() -> str:
    now = time.time()
    _prune_expired_oauth_states(now)
    # Cap pending states to prevent unbounded memory growth
    if len(_OAUTH_PENDING_STATES) >= 256:
        oldest = min(_OAUTH_PENDING_STATES, key=_OAUTH_PENDING_STATES.get)
        _OAUTH_PENDING_STATES.pop(oldest, None)
    state = secrets.token_urlsafe(24)
    _OAUTH_PENDING_STATES[state] = now + OAUTH_STATE_TTL_SECONDS
    return state


def _consume_oauth_state(state: Optional[str], cookie_state: Optional[str]) -> bool:
    if not state:
        return False
    _prune_expired_oauth_states()
    exp = _OAUTH_PENDING_STATES.pop(state, None)
    if exp is None or exp <= time.time():
        return False
    if cookie_state and not hmac.compare_digest(cookie_state, state):
        return False
    return True


class ConnectTokenRequest(BaseModel):
    token: str


def _get_persistent_token_paths() -> List[Path]:
    """Candidate disk locations in mounted persistent volumes for storing GitHub token."""
    paths = [
        Path("/root/.gemini/github_token"),
        Path("/app/workspace/.gemini/github_token"),
        Path(getattr(settings, "workspace_path", "/app/workspace")) / ".gemini/github_token",
        Path.home() / ".gemini/github_token"
    ]
    unique = []
    seen = set()
    for p in paths:
        try:
            r = p.resolve()
            if str(r) not in seen:
                seen.add(str(r))
                unique.append(p)
        except Exception:
            unique.append(p)
    return unique


def _save_persistent_token(token: str, method: str = "oauth"):
    """Persist active token to mounted disk storage so it survives container rebuilds."""
    global ACTIVE_AUTH_METHOD, DISCONNECTED_BY_USER
    ACTIVE_AUTH_METHOD = method
    DISCONNECTED_BY_USER = False
    for p in _get_persistent_token_paths():
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(token.strip(), encoding="utf-8")
        except Exception as e:
            logger.warning(f"Could not persist GitHub token to {p}: {e}")


def _clear_persistent_token():
    """Remove persisted token files across all volumes."""
    global ACTIVE_AUTH_METHOD, DISCONNECTED_BY_USER
    ACTIVE_AUTH_METHOD = None
    DISCONNECTED_BY_USER = True
    for p in _get_persistent_token_paths():
        if p.exists():
            try:
                p.unlink()
            except Exception as e:
                logger.warning(f"Could not delete GitHub token file {p}: {e}")


def _scan_env_file_for_token() -> Optional[str]:
    """Scan host/app .env paths for GITHUB_TOKEN when explicitly reloaded."""
    candidates = [
        Path("/app/.env"),
        Path(".env"),
        Path("/opt/agent-core/.env"),
    ]
    for env_path in candidates:
        if env_path.exists():
            try:
                for line in env_path.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if line.startswith("GITHUB_TOKEN=") and not line.startswith("#"):
                        val = line.split("=", 1)[1].strip().strip('"').strip("'")
                        if val and val != "ghp_your_github_token_here":
                            return val
            except Exception as e:
                logger.warning(f"Failed to read {env_path}: {e}")
    return None


def _get_active_token() -> Optional[str]:
    """Retrieve active GitHub token from runtime env/settings or persisted OAuth/session file."""
    global ACTIVE_AUTH_METHOD
    if DISCONNECTED_BY_USER:
        return None

    token = getattr(settings, "github_token", None) or os.environ.get("GITHUB_TOKEN")
    if token and token.strip() and token != "ghp_your_github_token_here":
        if not ACTIVE_AUTH_METHOD:
            ACTIVE_AUTH_METHOD = "env"
        return token.strip()

    # Check persistent disk file in mounted session volume (OAuth / manual UI login)
    for p in _get_persistent_token_paths():
        if p.exists():
            try:
                saved = p.read_text(encoding="utf-8").strip()
                if saved and saved != "ghp_your_github_token_here":
                    settings.github_token = saved
                    os.environ["GITHUB_TOKEN"] = saved
                    if not ACTIVE_AUTH_METHOD:
                        ACTIVE_AUTH_METHOD = "oauth"
                    return saved
            except Exception as e:
                logger.warning(f"Failed to read persistent token from {p}: {e}")

    return None


@github_router.get("/status")
async def get_github_status(request: Request = None) -> Dict[str, Any]:
    """Check if GitHub integration is connected and return authenticated user profile."""
    global ACTIVE_AUTH_METHOD
    token = _get_active_token()
    oauth_configured = bool(settings.github_client_id and settings.github_client_secret)
    is_public_viewer = (
        request is not None
        and bool(get_configured_auth_token())
        and is_public_showcase_mode()
        and not is_request_admin(request)
    )

    if not token or token == "ghp_your_github_token_here":
        ACTIVE_AUTH_METHOD = None
        return {
            "connected": False,
            "oauth_configured": oauth_configured,
            "auth_method": None,
            "message": "GitHub not connected. Please sign in with your GitHub account."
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
                auth_method = ACTIVE_AUTH_METHOD or "oauth"
                return {
                    "connected": True,
                    "oauth_configured": oauth_configured,
                    "auth_method": auth_method,
                    "username": data.get("login"),
                    "name": data.get("name"),
                    "avatar_url": data.get("avatar_url"),
                    "html_url": data.get("html_url"),
                    "public_repos": data.get("public_repos", 0),
                    "total_private_repos": (None if is_public_viewer else data.get("total_private_repos", 0)),
                    "showcase_redacted": is_public_viewer,
                }
            elif res.status_code == 401:
                return {
                    "connected": False,
                    "oauth_configured": oauth_configured,
                    "auth_method": None,
                    "error": "GitHub Token is invalid or expired (401 Unauthorized)."
                }
            else:
                return {
                    "connected": False,
                    "oauth_configured": oauth_configured,
                    "auth_method": None,
                    "error": f"GitHub API returned error: HTTP {res.status_code}"
                }
    except Exception as e:
        logger.warning(f"Failed to verify GitHub token: {e}")
        return {
            "connected": False,
            "oauth_configured": oauth_configured,
            "auth_method": None,
            "error": f"Connection check failed: {str(e)}"
        }


@github_router.get("/oauth/login")
async def github_oauth_login(request: Request):
    """Redirect to official GitHub OAuth authorization page."""
    if not settings.github_client_id:
        err_q = urllib.parse.quote_plus("GITHUB_CLIENT_ID dan GITHUB_CLIENT_SECRET belum dikonfigurasi di .env")
        return RedirectResponse(
            url=f"/?github_error={err_q}",
            status_code=302
        )

    state = _issue_oauth_state()
    redirect_uri = settings.github_oauth_redirect_uri or "http://localhost:8000/api/github/oauth/callback"
    scope = "repo,read:user"

    auth_url = (
        f"https://github.com/login/oauth/authorize"
        f"?client_id={urllib.parse.quote_plus(settings.github_client_id)}"
        f"&redirect_uri={urllib.parse.quote_plus(redirect_uri)}"
        f"&scope={urllib.parse.quote_plus(scope)}"
        f"&state={urllib.parse.quote_plus(state)}"
        f"&prompt=select_account"
    )
    response = RedirectResponse(url=auth_url, status_code=307)
    response.set_cookie(
        key=OAUTH_STATE_COOKIE_NAME,
        value=state,
        max_age=OAUTH_STATE_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
        path="/api/github/oauth/callback",
    )
    return response


@github_router.get("/oauth/callback")
async def github_oauth_callback(
    request: Request,
    code: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    error: Optional[str] = Query(None),
    error_description: Optional[str] = Query(None)
):
    """Handle OAuth callback from GitHub and exchange authorization code for access token."""
    global ACTIVE_AUTH_METHOD

    if error:
        err_msg = error_description or error
        logger.error(f"GitHub OAuth error: {err_msg}")
        return RedirectResponse(url=f"/?github_error={urllib.parse.quote_plus(err_msg)}", status_code=302)

    if not code:
        return RedirectResponse(url="/?github_error=Missing+authorization+code", status_code=302)

    cookie_state = request.cookies.get(OAUTH_STATE_COOKIE_NAME)
    if not _consume_oauth_state(state, cookie_state):
        logger.warning("Rejected GitHub OAuth callback due to missing, invalid, or expired CSRF state.")
        resp = RedirectResponse(url="/?github_error=Invalid+or+expired+OAuth+state", status_code=302)
        resp.delete_cookie(OAUTH_STATE_COOKIE_NAME, path="/api/github/oauth/callback")
        return resp

    if not settings.github_client_id or not settings.github_client_secret:
        return RedirectResponse(url="/?github_error=OAuth+credentials+missing", status_code=302)

    token_url = "https://github.com/login/oauth/access_token"
    payload = {
        "client_id": settings.github_client_id,
        "client_secret": settings.github_client_secret,
        "code": code,
        "redirect_uri": settings.github_oauth_redirect_uri
    }
    headers = {"Accept": "application/json"}

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            res = await client.post(token_url, json=payload, headers=headers)
            data = res.json()

        if "access_token" in data:
            access_token = data["access_token"]
            settings.github_token = access_token
            os.environ["GITHUB_TOKEN"] = access_token
            _save_persistent_token(access_token, method="oauth")
            try:
                from ..db.auth_db import save_auth_session
                await save_auth_session("github", access_token, auth_type="oauth")
            except Exception as dbe:
                logger.warning(f"Could not persist GitHub session to DB: {dbe}")
            logger.info("Successfully authenticated via official GitHub OAuth and persisted session to disk & PostgreSQL.")
            resp = RedirectResponse(url="/?github=connected", status_code=302)
            resp.delete_cookie(OAUTH_STATE_COOKIE_NAME, path="/api/github/oauth/callback")
            return resp
        else:
            err = data.get("error_description") or data.get("error") or "Token exchange failed"
            logger.error(f"GitHub OAuth token exchange failed: {err}")
            return RedirectResponse(url=f"/?github_error={urllib.parse.quote_plus(err)}", status_code=302)
    except Exception as e:
        logger.error(f"Exception during GitHub OAuth exchange: {e}")
        return RedirectResponse(url=f"/?github_error={urllib.parse.quote_plus(str(e))}", status_code=302)


@github_router.post("/reload-env")
async def reload_github_env(request: Request) -> Dict[str, Any]:
    """Force re-read GITHUB_TOKEN from .env file without container restart."""
    global ACTIVE_AUTH_METHOD, DISCONNECTED_BY_USER
    token = _scan_env_file_for_token()
    if token:
        DISCONNECTED_BY_USER = False
        settings.github_token = token
        os.environ["GITHUB_TOKEN"] = token
        ACTIVE_AUTH_METHOD = "env"
        try:
            from ..db.auth_db import save_auth_session
            await save_auth_session("github", token, auth_type="env")
        except Exception:
            pass
        return await get_github_status(request)
    else:
        return {
            "connected": False,
            "status": "not_found",
            "message": "GitHub not connected. Please sign in with your GitHub account."
        }


@github_router.post("/connect")
async def connect_github_token(req: ConnectTokenRequest) -> Dict[str, Any]:
    """Programmatic token connect fallback (for tests or automated scripts)."""
    global ACTIVE_AUTH_METHOD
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

    settings.github_token = token
    os.environ["GITHUB_TOKEN"] = token
    _save_persistent_token(token, method="manual")
    try:
        from ..db.auth_db import save_auth_session
        await save_auth_session("github", token, auth_type="manual", account_info=user_data)
    except Exception as dbe:
        logger.warning(f"Could not persist GitHub session to DB: {dbe}")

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


async def _revoke_github_oauth_grant(token: Optional[str]) -> None:
    """Best-effort revocation of GitHub OAuth grant so next login prompts account selection/consent."""
    client_id = (settings.github_client_id or "").strip()
    client_secret = (settings.github_client_secret or "").strip()
    if not token or not client_id or not client_secret:
        return

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.request(
                "DELETE",
                f"https://api.github.com/applications/{client_id}/grant",
                auth=(client_id, client_secret),
                headers={"Accept": "application/vnd.github+json", "User-Agent": "Autonomous-Security-Bot"},
                json={"access_token": token},
            )
    except Exception as exc:
        logger.debug(f"Could not revoke GitHub OAuth grant: {exc}")


@github_router.post("/logout")
@github_router.post("/disconnect")
async def logout_github(response: Response) -> Dict[str, Any]:
    """Log out of the active GitHub session, revoke OAuth grant when applicable, and clear persisted state."""
    global ACTIVE_AUTH_METHOD
    current_token = _get_active_token()
    current_method = ACTIVE_AUTH_METHOD

    settings.github_token = None
    os.environ.pop("GITHUB_TOKEN", None)
    _clear_persistent_token()
    _OAUTH_PENDING_STATES.clear()
    response.delete_cookie(OAUTH_STATE_COOKIE_NAME, path="/api/github/oauth/callback")

    if current_method == "oauth" and current_token:
        await _revoke_github_oauth_grant(current_token)

    try:
        from ..db.auth_db import delete_auth_session
        await delete_auth_session("github")
    except Exception as dbe:
        logger.warning(f"Could not remove GitHub session from DB: {dbe}")
    return {
        "status": "disconnected",
        "logged_out": True,
        "message": "GitHub account logged out."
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
