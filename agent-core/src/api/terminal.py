import os
import sys
import asyncio
import logging
from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse

from pathlib import Path

from ..config import settings
from .auth import extract_ws_token, get_configured_auth_token, is_valid_auth_token

logger = logging.getLogger(__name__)

terminal_router = APIRouter()

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"


def is_web_terminal_enabled() -> bool:
    """Return whether the interactive Web Terminal is enabled via configuration/env."""
    if not settings.enable_web_terminal:
        return False
    env_val = os.environ.get("ENABLE_WEB_TERMINAL")
    if env_val is not None:
        return env_val.strip().lower() not in ("0", "false", "no", "off")
    return True


def get_terminal_html() -> str:
    template_path = TEMPLATES_DIR / "terminal.html"
    return template_path.read_text(encoding="utf-8")


TERMINAL_HTML = get_terminal_html()


@terminal_router.get("/terminal", response_class=HTMLResponse)
async def get_terminal_page():
    """Serves the interactive Web Terminal HTML UI."""
    if not is_web_terminal_enabled():
        raise HTTPException(
            status_code=403,
            detail="Web Terminal is disabled by configuration (ENABLE_WEB_TERMINAL=false).",
        )
    return HTMLResponse(content=get_terminal_html())


@terminal_router.websocket("/ws/terminal")
async def websocket_terminal_endpoint(websocket: WebSocket):
    """Bridges browser WebSocket to a real interactive PTY shell (Linux/VPS)."""
    if not is_web_terminal_enabled():
        await websocket.close(code=1008)
        return
    if get_configured_auth_token() and not is_valid_auth_token(extract_ws_token(websocket)):
        await websocket.close(code=1008)
        return

    await websocket.accept()

    # Determine OS shell
    is_windows = sys.platform == "win32"

    if not is_windows:
        # Native Linux / Docker PTY execution
        import pty
        master_fd, slave_fd = pty.openpty()

        workspace_dir = os.environ.get("WORKSPACE_PATH", "/app/workspace")
        os.makedirs(workspace_dir, exist_ok=True)

        shell = os.environ.get("SHELL", "/bin/bash")
        jail_rc = "/etc/terminal_jail.rc"
        shell_args = [shell]
        if os.path.exists(jail_rc):
            shell_args.extend(["--rcfile", jail_rc, "-i"])

        proc = await asyncio.create_subprocess_exec(
            *shell_args,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            cwd=workspace_dir
        )
        os.close(slave_fd)

        async def read_from_pty():
            loop = asyncio.get_running_loop()
            while True:
                try:
                    data = await loop.run_in_executor(None, os.read, master_fd, 1024)
                    if not data:
                        break
                    await websocket.send_text(data.decode("utf-8", errors="replace"))
                except Exception:
                    break

        async def write_to_pty():
            loop = asyncio.get_running_loop()
            while True:
                try:
                    msg = await websocket.receive_text()
                    await loop.run_in_executor(None, os.write, master_fd, msg.encode("utf-8"))
                except WebSocketDisconnect:
                    break
                except Exception:
                    break

        pty_read_task = asyncio.create_task(read_from_pty())
        pty_write_task = asyncio.create_task(write_to_pty())

        try:
            _, pending = await asyncio.wait(
                [pty_read_task, pty_write_task],
                return_when=asyncio.FIRST_COMPLETED
            )
            for task in pending:
                task.cancel()
        finally:
            try:
                os.close(master_fd)
            except Exception:
                pass
            if proc.returncode is None:
                try:
                    proc.terminate()
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    try:
                        proc.kill()
                        await proc.wait()
                    except Exception:
                        pass
                except Exception:
                    pass

    else:
        # Windows development fallback: spawn cmd / powershell
        workspace_dir = os.environ.get("WORKSPACE_PATH", os.path.join(os.getcwd(), "workspace"))
        os.makedirs(workspace_dir, exist_ok=True)
        cmd = ["cmd.exe"]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=workspace_dir
        )

        async def read_stdout():
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                await websocket.send_text(line.decode("utf-8", errors="replace"))

        async def write_stdin():
            while True:
                try:
                    msg = await websocket.receive_text()
                    proc.stdin.write(msg.encode("utf-8"))
                    await proc.stdin.drain()
                except WebSocketDisconnect:
                    break
                except Exception:
                    break

        stdout_task = asyncio.create_task(read_stdout())
        stdin_task = asyncio.create_task(write_stdin())

        try:
            _, pending = await asyncio.wait(
                [stdout_task, stdin_task],
                return_when=asyncio.FIRST_COMPLETED
            )
            for task in pending:
                task.cancel()
        finally:
            if proc.returncode is None:
                try:
                    proc.terminate()
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    try:
                        proc.kill()
                        await proc.wait()
                    except Exception:
                        pass
                except Exception:
                    pass
