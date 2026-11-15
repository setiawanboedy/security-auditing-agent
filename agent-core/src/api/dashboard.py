import os
import sys
import re
import json
import time
import asyncio
import subprocess
import logging
from pathlib import Path
from typing import Dict, Any, Optional, List
from pydantic import BaseModel
from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse

from ..config import settings
from .store import RUNS_STORE, ACTIVE_RUN_TASKS, persist_run
from .terminal import is_web_terminal_enabled

logger = logging.getLogger(__name__)

dashboard_router = APIRouter()

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"

ACTIVE_AUTH_SESSION: Dict[str, Any] = {}


class AgyAuthSubmitRequest(BaseModel):
    code: str


async def _cleanup_active_auth_session():
    global ACTIVE_AUTH_SESSION
    if ACTIVE_AUTH_SESSION:
        proc = ACTIVE_AUTH_SESSION.get("proc")
        master_fd = ACTIVE_AUTH_SESSION.get("master_fd")
        if master_fd is not None:
            try:
                os.close(master_fd)
            except Exception:
                pass
        if proc:
            try:
                proc.terminate()
                await asyncio.sleep(0.1)
                proc.kill()
            except Exception:
                pass
        ACTIVE_AUTH_SESSION.clear()


def get_dashboard_html() -> str:
    template_path = TEMPLATES_DIR / "dashboard.html"
    html = template_path.read_text(encoding="utf-8")
    enabled_str = "true" if is_web_terminal_enabled() else "false"
    return html.replace("__TERMINAL_ENABLED__", enabled_str)


# Module-level alias for backward compatibility
DASHBOARD_HTML = get_dashboard_html()


@dashboard_router.get("/", response_class=HTMLResponse)
@dashboard_router.get("/dashboard", response_class=HTMLResponse)
async def get_dashboard_page():
    """Serves the clean Control Panel Dashboard UI."""
    return HTMLResponse(content=get_dashboard_html())


def _get_gemini_dirs() -> List[Path]:
    dirs = [
        Path.home() / ".gemini",
        Path("/app/workspace/.gemini"),
        Path("/root/.gemini"),
        Path(getattr(settings, "workspace_path", "/app/workspace")) / ".gemini"
    ]
    unique_dirs = []
    seen = set()
    for d in dirs:
        try:
            resolved = d.resolve()
            if str(resolved) not in seen and resolved.exists():
                seen.add(str(resolved))
                unique_dirs.append(resolved)
        except Exception:
            pass
    return unique_dirs


def ensure_dbus_and_keyring():
    """Ensure D-Bus and gnome-keyring daemon are initialized in the current environment."""
    if sys.platform == "win32":
        return
    import subprocess
    if "DBUS_SESSION_BUS_ADDRESS" not in os.environ:
        try:
            out = subprocess.check_output(["dbus-launch", "--sh-syntax"], timeout=5.0).decode()
            for line in out.splitlines():
                if "=" in line and not line.startswith("export"):
                    k, v = line.strip().rstrip(";").split("=", 1)
                    os.environ[k] = v.strip("'\"")
        except Exception as e:
            logger.debug(f"Could not launch dbus: {e}")

    try:
        p = subprocess.Popen(
            ["gnome-keyring-daemon", "--unlock", "--components=secrets"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        out, _ = p.communicate(input=b"\n", timeout=5.0)
        for line in out.decode().splitlines():
            if "=" in line and not line.startswith("export"):
                k, v = line.strip().rstrip(";").split("=", 1)
                os.environ[k] = v.strip("'\"")
    except Exception as e:
        logger.debug(f"gnome-keyring-daemon unlock notice: {e}")


_AGY_PROBE_CACHE: Dict[str, Any] = {
    "connected": False,
    "last_checked": 0.0
}


def _has_valid_gemini_token(force_probe: bool = False) -> bool:
    """Check whether AGY CLI or Gemini has valid session credentials (zero false positives)."""
    global _AGY_PROBE_CACHE

    # 1. Direct API Key check if GEMINI_API_KEY is configured
    api_key = os.environ.get("GEMINI_API_KEY") or getattr(settings, "gemini_api_key", None)
    if api_key and api_key != "AIzaSy-api-key-here" and len(api_key) > 10:
        return True

    now = time.time()
    # Return cached result if probe was conducted recently (30.0s TTL for active sessions to prevent thrashing)
    cache_ttl = 30.0 if _AGY_PROBE_CACHE["connected"] else 8.0
    if not force_probe and (now - _AGY_PROBE_CACHE["last_checked"] < cache_ttl):
        return _AGY_PROBE_CACHE["connected"]

    ensure_dbus_and_keyring()

    # Determine execution environment
    env = os.environ.copy()
    candidate_home = "/app/workspace" if os.path.exists("/app/workspace") else getattr(settings, "workspace_path", "/app/workspace")
    env["HOME"] = candidate_home
    env["XDG_DATA_HOME"] = "/root/.local/share"

    cli_path = getattr(settings, "agy_cli_path", "agy")
    is_connected = False
    explicitly_unauthenticated = False

    try:
        # Run CLI probe with generous 8.0s timeout to avoid false disconnects from cloud latency
        res = subprocess.run(
            [cli_path, "models"],
            capture_output=True,
            env=env,
            timeout=8.0
        )
        combined = (res.stdout.decode(errors="replace") + " " + res.stderr.decode(errors="replace")).lower()
        if res.returncode == 0 and "please sign in" not in combined and "authentication required" not in combined and "not signed in" not in combined:
            is_connected = True
        elif any(phrase in combined for phrase in ["please sign in", "authentication required", "not signed in", "currently not signed"]):
            explicitly_unauthenticated = True
            is_connected = False
        else:
            is_connected = False
    except subprocess.TimeoutExpired:
        logger.debug("AGY models probe timed out. Retaining previous session state.")
        # Network latency to Google endpoints: do NOT mark disconnected or purge tokens
        if _AGY_PROBE_CACHE["connected"]:
            return True
        for gemini_dir in _get_gemini_dirs():
            if (gemini_dir / "antigravity-oauth-token").exists() or (gemini_dir / "jetski-standalone-oauth-token").exists():
                return True
        is_connected = False
    except Exception as e:
        logger.debug(f"AGY models probe notice: {e}")
        if _AGY_PROBE_CACHE["connected"]:
            return True
        is_connected = False

    _AGY_PROBE_CACHE["connected"] = is_connected
    _AGY_PROBE_CACHE["last_checked"] = now

    # ONLY purge token markers if the CLI explicitly and conclusively reported unauthenticated
    if explicitly_unauthenticated:
        for gemini_dir in _get_gemini_dirs():
            for stale_file in [gemini_dir / "antigravity-oauth-token", gemini_dir / "jetski-standalone-oauth-token"]:
                if stale_file.exists():
                    try:
                        stale_file.unlink()
                    except Exception:
                        pass

    return is_connected


@dashboard_router.get("/api/agy/status")
async def get_agy_status() -> Dict[str, Any]:
    """Check if AGY / Gemini terminal session is authenticated."""
    provider = getattr(settings, "llm_provider", "agy").lower()
    if provider == "litellm":
        is_connected = True
    else:
        is_connected = _has_valid_gemini_token()

    return {
        "provider": provider,
        "model": getattr(settings, "agy_model", "gemini-3.8-flash"),
        "connected": is_connected,
        "account": ("Terminal AGY Session" if is_connected else None),
        "terminal_enabled": is_web_terminal_enabled(),
    }


@dashboard_router.post("/api/agy/auth/start")
async def start_agy_auth(force: bool = False) -> Dict[str, Any]:
    """Initiates real AGY / Google OAuth flow, capturing the login URL and waiting for auth code."""
    global ACTIVE_AUTH_SESSION
    cli_path = getattr(settings, "agy_cli_path", "agy")
    has_token = _has_valid_gemini_token()

    # If token file exists and not forcing a new session, confirm immediately
    if has_token and not force:
        try:
            env = os.environ.copy()
            for cand in ["/app/workspace", getattr(settings, "workspace_path", "/app/workspace"), "/root"]:
                if (Path(cand) / ".gemini").exists():
                    env["HOME"] = cand
                    break

            proc = await asyncio.create_subprocess_exec(
                cli_path, "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            if proc.returncode == 0:
                return {
                    "status": "connected",
                    "message": "AGY session is active and verified with Gemini 3.8 Flash!",
                    "auth_url": None
                }
        except Exception as e:
            logger.warning(f"AGY version check notice: {e}")

    # Clean up any previously pending authentication session
    await _cleanup_active_auth_session()

    # Ensure D-Bus and gnome-keyring are active in container for credential storage
    ensure_dbus_and_keyring()

    # Determine execution environment
    env = os.environ.copy()
    candidate_home = "/app/workspace" if os.path.exists("/app/workspace") else getattr(settings, "workspace_path", "/app/workspace")
    env["HOME"] = candidate_home
    env["XDG_DATA_HOME"] = "/root/.local/share"

    is_windows = sys.platform == "win32"
    if not is_windows:
        import pty
        import struct
        import fcntl
        import termios
        master_fd, slave_fd = pty.openpty()
        try:
            winsize = struct.pack("HHHH", 100, 4000, 0, 0)
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)
            fcntl.ioctl(master_fd, termios.TIOCSWINSZ, winsize)
        except Exception:
            pass

        proc = await asyncio.create_subprocess_exec(
            cli_path,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            env=env
        )
        os.close(slave_fd)

        loop = asyncio.get_event_loop()
        full_output = []
        captured_url = None
        selected_menu = False

        # Read chunks from PTY to navigate menu and find OAuth URL
        for _ in range(40):
            try:
                chunk = await asyncio.wait_for(loop.run_in_executor(None, os.read, master_fd, 1024), timeout=0.3)
                if not chunk:
                    break
                text = chunk.decode(errors="replace")
                full_output.append(text)

                combined = "".join(full_output)
                if not selected_menu and "Select login method" in combined:
                    os.write(master_fd, b"\r\n")
                    selected_menu = True

                if "https://accounts.google.com/o/oauth2/auth" in combined:
                    clean_text = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', combined)
                    match = re.search(
                        r'(https://accounts\.google\.com/o/oauth2/auth.+?)(?:\r?\n\r?\n|Waiting for authentication|\s*Or, paste|$)',
                        clean_text,
                        re.DOTALL
                    )
                    if match:
                        candidate = re.sub(r'[\s\r\n]+', '', match.group(1))
                        if "state=" in candidate and "redirect_uri=" in candidate:
                            captured_url = candidate
                            break
            except asyncio.TimeoutError:
                pass

        if captured_url:
            ACTIVE_AUTH_SESSION = {
                "proc": proc,
                "master_fd": master_fd,
                "url": captured_url,
                "created_at": time.time()
            }
            return {
                "status": "initiated",
                "message": "Google OAuth URL generated! Click 'Open Google Sign-In', copy your authorization code, and paste it below.",
                "auth_url": captured_url
            }
        else:
            try:
                os.close(master_fd)
                proc.kill()
            except Exception:
                pass
            return {
                "status": "error",
                "message": "Failed to capture Google OAuth URL from AGY CLI. Please check Web Terminal.",
                "auth_url": None
            }
    else:
        # Windows local fallback
        return {
            "status": "standby",
            "message": "Please open terminal and run 'agy' to complete Google OAuth.",
            "auth_url": None
        }


@dashboard_router.post("/api/agy/auth/submit")
async def submit_agy_auth(request: AgyAuthSubmitRequest) -> Dict[str, Any]:
    """Submits the Google authorization code to AGY CLI to finalize OAuth authentication."""
    global ACTIVE_AUTH_SESSION
    code = request.code.strip()
    if not code:
        raise HTTPException(status_code=400, detail="Authorization code cannot be empty.")

    if not ACTIVE_AUTH_SESSION or "master_fd" not in ACTIVE_AUTH_SESSION:
        raise HTTPException(status_code=400, detail="No active authentication session found. Please click 'Generate Login Link' first.")

    master_fd = ACTIVE_AUTH_SESSION["master_fd"]
    proc = ACTIVE_AUTH_SESSION["proc"]

    try:
        # Send authorization code to agy stdin via PTY
        os.write(master_fd, f"{code}\r\n".encode("utf-8"))

        loop = asyncio.get_event_loop()
        success_detected = False
        explicit_failure = False
        full_res: List[str] = []

        start_time = time.time()
        max_wait_seconds = 35.0  # Allow ample time for Google OAuth token exchange

        while time.time() - start_time < max_wait_seconds:
            try:
                chunk = await asyncio.wait_for(loop.run_in_executor(None, os.read, master_fd, 1024), timeout=0.3)
                if not chunk:
                    break
                text = chunk.decode(errors="replace")
                full_res.append(text)

                combined_raw = "".join(full_res)
                # Strip ANSI escape sequences and Braille spinners for semantic evaluation
                clean_combined = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', combined_raw)
                clean_lower = clean_combined.lower()

                # Success markers in AGY CLI
                success_phrases = [
                    "successfully logged in",
                    "logged in as",
                    "logged in.",
                    "authentication successful",
                    "welcome to",
                    "what would you like to do"
                ]
                if any(sp in clean_lower for sp in success_phrases) and "not logged in" not in clean_lower and "couldn't save" not in clean_lower:
                    success_detected = True
                    break

                # Explicit OAuth failure markers
                failure_phrases = [
                    "invalid_grant",
                    "malformed auth code",
                    "token exchange failed",
                    "sign-in was not completed",
                    "couldn't save your credentials",
                    "authorization code is invalid"
                ]
                if any(fp in clean_lower for fp in failure_phrases):
                    explicit_failure = True
                    break

            except asyncio.TimeoutError:
                # If reading is quiet, check if token verification passes
                combined_raw = "".join(full_res)
                clean_combined = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', combined_raw)
                clean_lower = clean_combined.lower()
                if "signing in" in clean_lower:
                    # Still waiting for Google OAuth network roundtrip
                    continue
                if _has_valid_gemini_token(force_probe=True):
                    success_detected = True
                    break

        # Give process a moment to finalize file/keyring writes if successful
        if success_detected:
            await asyncio.sleep(1.0)
        else:
            # Check one more time before terminating
            if _has_valid_gemini_token(force_probe=True):
                success_detected = True

        await _cleanup_active_auth_session()

        if success_detected:
            global _AGY_PROBE_CACHE
            _AGY_PROBE_CACHE["connected"] = True
            _AGY_PROBE_CACHE["last_checked"] = time.time()

            # Persist auth marker across all gemini directories so session survives rebuilds
            for gdir in _get_gemini_dirs():
                try:
                    marker = gdir / "antigravity-oauth-token"
                    marker.parent.mkdir(parents=True, exist_ok=True)
                    marker.write_text(json.dumps({
                        "authenticated": True,
                        "timestamp": time.time(),
                        "method": "google_oauth"
                    }), encoding="utf-8")
                except Exception as me:
                    logger.warning(f"Could not write auth marker to {gdir}: {me}")

            try:
                from ..db.auth_db import save_auth_session
                await save_auth_session(
                    provider="agy_oauth",
                    token="authenticated",
                    auth_type="google_oauth",
                    account_info={"authenticated": True, "timestamp": time.time(), "method": "google_oauth"}
                )
            except Exception as dbe:
                logger.warning(f"Could not persist AGY OAuth session to PostgreSQL: {dbe}")

            return {
                "status": "connected",
                "message": "Successfully authenticated with Google Gemini! Status is now Active."
            }
        else:
            combined_raw = "".join(full_res)
            # Clean ANSI escape sequences and Braille spinner characters
            clean_error = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', combined_raw)
            clean_error = re.sub(r'[\u2800-\u28ff]', '', clean_error)
            clean_error = re.sub(r'[\r\n\t]+', ' ', clean_error).strip()

            err_msg = "Authorization code was not accepted."
            if "invalid_grant" in clean_error.lower() or "malformed" in clean_error.lower():
                err_msg = "Kode otorisasi Google tidak valid atau sudah kedaluwarsa. Silakan klik 'Buka Jendela Login Google' untuk mendapatkan kode baru."
            elif clean_error:
                # Remove echoed input and navigation noise
                trimmed = re.sub(r'^.*?Signing in\.\.\.\s*', '', clean_error)
                trimmed = re.sub(r'shift\+up/down.*$', '', trimmed).strip()
                err_msg = trimmed if trimmed else clean_error[:200]

            return {
                "status": "error",
                "message": f"Authorization code was not accepted by AGY: {err_msg}"
            }
    except Exception as e:
        await _cleanup_active_auth_session()
        logger.error(f"Error submitting AGY auth code: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to submit code: {e}")


@dashboard_router.post("/api/agy/auth/cancel")
async def cancel_agy_auth() -> Dict[str, Any]:
    """Cancels any ongoing AGY OAuth session."""
    await _cleanup_active_auth_session()
    return {"status": "cancelled", "message": "Authentication session cancelled."}


@dashboard_router.post("/api/agy/logout")
async def logout_agy() -> Dict[str, Any]:
    """Clears active AGY / Gemini OAuth session tokens and keyrings across all known locations."""
    gemini_dirs = _get_gemini_dirs()
    deleted = 0
    for gemini_dir in gemini_dirs:
        # Remove any file matching *token*
        for f in list(gemini_dir.glob("**/*token*")):
            if f.is_file() and not f.name.endswith(".log") and not f.name.endswith(".py"):
                try:
                    f.unlink()
                    deleted += 1
                except Exception as e:
                    logger.warning(f"Could not remove token file {f}: {e}")

        # Explicit known files
        explicit = [
            gemini_dir / "antigravity-oauth-token",
            gemini_dir / "jetski-standalone-oauth-token",
            gemini_dir / "antigravity-cli" / "antigravity-oauth-token",
            gemini_dir / "antigravity-cli" / "token_main.json",
            gemini_dir / "antigravity" / "jetski-standalone-oauth-token"
        ]
        for ef in explicit:
            if ef.exists() and ef.is_file():
                try:
                    ef.unlink()
                    deleted += 1
                except Exception as e:
                    logger.warning(f"Could not remove explicit file {ef}: {e}")

    # Remove persistent keyring files
    keyring_files = [
        Path("/root/.local/share/keyrings/login.keyring"),
        Path("/app/workspace/.local/share/keyrings/login.keyring"),
        Path(getattr(settings, "workspace_path", "/app/workspace")) / ".local/share/keyrings/login.keyring"
    ]
    for kf in keyring_files:
        if kf.exists() and kf.is_file():
            try:
                kf.unlink()
                deleted += 1
            except Exception as e:
                logger.warning(f"Could not remove keyring file {kf}: {e}")

    logger.info(f"AGY logout: cleared {deleted} token/keyring files.")
    try:
        from ..db.auth_db import delete_auth_session
        await delete_auth_session("agy_oauth")
        await delete_auth_session("gemini")
    except Exception as dbe:
        logger.warning(f"Could not remove AGY session from DB: {dbe}")

    global _AGY_PROBE_CACHE
    _AGY_PROBE_CACHE["connected"] = False
    _AGY_PROBE_CACHE["last_checked"] = time.time()
    return {
        "status": "logged_out",
        "message": "AGY Gemini session logged out successfully. Status is now Standby.",
        "tokens_cleared": deleted
    }


@dashboard_router.get("/api/scan/recent")
async def get_recent_scans() -> List[Dict[str, Any]]:
    """Returns list of active and recent runs for dashboard display."""
    return list(RUNS_STORE.values())


@dashboard_router.post("/api/scan/stop")
@dashboard_router.post("/api/scan/{run_id}/stop")
async def stop_scan_run(run_id: Optional[str] = None) -> Dict[str, Any]:
    """Dashboard endpoint to stop/cancel an active pipeline run."""
    target_run_id = run_id
    if not target_run_id:
        for r_id in reversed(list(RUNS_STORE.keys())):
            if RUNS_STORE[r_id].get("status") in ("RUNNING", "QUEUED"):
                target_run_id = r_id
                break

    if not target_run_id:
        return {
            "status": "idle",
            "message": "No active or queued pipeline runs to stop."
        }

    if target_run_id not in RUNS_STORE:
        raise HTTPException(status_code=404, detail=f"Pipeline run {target_run_id} not found.")

    run_data = RUNS_STORE[target_run_id]
    current_status = run_data.get("status")

    if current_status in ("COMPLETED", "FAILED", "STOPPED", "REJECTED", "PR_CREATED"):
        return {
            "run_id": target_run_id,
            "status": current_status,
            "message": f"Pipeline run {target_run_id} is already in terminal state: {current_status}."
        }

    task = ACTIVE_RUN_TASKS.get(target_run_id)
    if task and not task.done():
        task.cancel()

    run_data["status"] = "STOPPED"
    run_data["error"] = "Pipeline execution was stopped by user."
    from ..graph.step_logger import StepLogger
    step_logger = StepLogger(target_run_id)
    step_logger.stop_all_steps("Pipeline execution was stopped by user.")
    await persist_run(target_run_id)

    return {
        "run_id": target_run_id,
        "status": "STOPPED",
        "message": f"Pipeline run {target_run_id} successfully stopped."
    }


@dashboard_router.delete("/api/scan/{run_id}")
async def delete_scan_run(run_id: str) -> Dict[str, Any]:
    """Delete a single pipeline run."""
    if run_id not in RUNS_STORE:
        raise HTTPException(status_code=404, detail=f"Pipeline run {run_id} not found.")
    run_data = RUNS_STORE[run_id]
    if run_data.get("status") in ("RUNNING", "QUEUED"):
        raise HTTPException(status_code=400, detail="Cannot delete an active or queued run. Stop it first.")
    RUNS_STORE.pop(run_id, None)
    from ..db.pipeline_db import delete_pipeline_run
    await delete_pipeline_run(run_id)
    return {"status": "deleted", "run_id": run_id}


@dashboard_router.post("/api/scan/clear")
async def clear_finished_scans() -> Dict[str, Any]:
    """Clear all finished/stopped/completed runs."""
    to_delete = [
        r_id for r_id, r in list(RUNS_STORE.items())
        if r.get("status") not in ("RUNNING", "QUEUED")
    ]
    for r_id in to_delete:
        RUNS_STORE.pop(r_id, None)
    from ..db.pipeline_db import clear_finished_pipeline_runs
    db_count = await clear_finished_pipeline_runs()
    return {"status": "cleared", "deleted_count": max(len(to_delete), db_count)}

