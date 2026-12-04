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
    "/api/auth/unlock",
    "/api/auth/logout",
}

PUBLIC_READONLY_GET_PATHS = {
    "/",
    "/dashboard",
    "/api/auth/session",
    "/api/analytics/llm",
    "/api/analytics/evals",
    "/api/analytics/overview",
    "/api/scan/recent",
    "/api/runs",
    "/api/agy/status",
    "/api/github/status",
}


def is_public_showcase_mode() -> bool:
    """Return True when anonymous visitors can view the read-only portfolio dashboard."""
    if getattr(settings, "public_showcase_mode", False):
        return True
    env_val = os.environ.get("PUBLIC_SHOWCASE_MODE")
    if env_val is not None:
        return env_val.strip().lower() in ("1", "true", "yes", "on")
    return False


def is_public_readonly_request(request: Request) -> bool:
    """Return True if request is an allowed read-only GET/HEAD route in Public Showcase Mode."""
    if not is_public_showcase_mode():
        return False
    if request.method.upper() not in ("GET", "HEAD"):
        return False
    path = request.url.path
    if path in PUBLIC_READONLY_GET_PATHS:
        return True
    if path.startswith("/scan/status/"):
        return True
    if path.startswith("/api/runs/") and path.endswith("/traces"):
        return True
    return False


def is_request_admin(request: Request) -> bool:
    """Return True if auth is disabled or the request carries a valid DASHBOARD_AUTH_TOKEN."""
    if not get_configured_auth_token():
        return True
    return is_valid_auth_token(extract_http_token(request))


def get_configured_auth_token() -> str:
    """Return configured DASHBOARD_AUTH_TOKEN, or empty string when auth is disabled."""
    return (settings.dashboard_auth_token or os.environ.get("DASHBOARD_AUTH_TOKEN") or "").strip()


def get_configured_n8n_callback_secret() -> str:
    """Return configured N8N_CALLBACK_SECRET, or empty string when unset."""
    return (settings.n8n_callback_secret or os.environ.get("N8N_CALLBACK_SECRET") or "").strip()


def get_configured_telegram_webhook_secret() -> str:
    """Return configured TELEGRAM_WEBHOOK_SECRET, or empty string when unset."""
    return (settings.telegram_webhook_secret or os.environ.get("TELEGRAM_WEBHOOK_SECRET") or "").strip()


def is_valid_auth_token(candidate: Optional[str]) -> bool:
    """Constant-time validation against configured DASHBOARD_AUTH_TOKEN."""
    expected = get_configured_auth_token()
    if not expected:
        return True
    if not candidate:
        return False
    return hmac.compare_digest(candidate.strip(), expected)


def is_valid_callback_secret(request: Request) -> bool:
    """Validate /remediate/callback using N8N_CALLBACK_SECRET (falling back to DASHBOARD_AUTH_TOKEN when set)."""
    expected = get_configured_n8n_callback_secret()
    if expected:
        candidate = (
            request.headers.get("x-callback-secret")
            or request.headers.get("x-auth-token")
            or _extract_bearer(request.headers.get("authorization"))
        )
        return bool(candidate) and hmac.compare_digest(candidate.strip(), expected)

    dashboard_token = get_configured_auth_token()
    if dashboard_token:
        return is_valid_auth_token(extract_http_token(request))

    return True


def is_valid_telegram_webhook_secret(request: Request) -> bool:
    """Validate Telegram webhook secret token header when TELEGRAM_WEBHOOK_SECRET is configured."""
    expected = get_configured_telegram_webhook_secret()
    if not expected:
        return True
    candidate = request.headers.get("x-telegram-bot-api-secret-token")
    return bool(candidate) and hmac.compare_digest(candidate.strip(), expected)


def is_https_request(request: Request) -> bool:
    """Detect whether the incoming request arrived over HTTPS (directly or behind reverse proxy)."""
    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return request.url.scheme == "https" or forwarded_proto == "https"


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
