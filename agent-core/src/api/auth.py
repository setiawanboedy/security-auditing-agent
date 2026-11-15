import hmac
import os
from typing import Optional
from fastapi import Request, WebSocket

from ..config import settings

AUTH_COOKIE_NAME = "secbot_auth"
PUBLIC_EXEMPT_PATHS = {
    "/health",
    "/api/github/oauth/callback",
    "/remediate/callback",
}


def get_configured_auth_token() -> str:
    """Return configured DASHBOARD_AUTH_TOKEN, or empty string when auth is disabled."""
    return (settings.dashboard_auth_token or os.environ.get("DASHBOARD_AUTH_TOKEN") or "").strip()


def is_valid_auth_token(candidate: Optional[str]) -> bool:
    """Constant-time validation against configured DASHBOARD_AUTH_TOKEN."""
    expected = get_configured_auth_token()
    if not expected:
        return True
    if not candidate:
        return False
    return hmac.compare_digest(candidate.strip(), expected)


def _extract_bearer(auth_header: Optional[str]) -> Optional[str]:
    if auth_header and auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return None


def extract_http_token(request: Request) -> Optional[str]:
    """Extract auth token from Bearer header, X-Auth-Token, query param, or cookie."""
    return (
        _extract_bearer(request.headers.get("authorization"))
        or request.headers.get("x-auth-token")
        or request.query_params.get("token")
        or request.cookies.get(AUTH_COOKIE_NAME)
    )


def extract_ws_token(websocket: WebSocket) -> Optional[str]:
    """Extract auth token for WebSocket handshakes."""
    return (
        websocket.query_params.get("token")
        or _extract_bearer(websocket.headers.get("authorization"))
        or websocket.headers.get("x-auth-token")
        or websocket.cookies.get(AUTH_COOKIE_NAME)
    )
