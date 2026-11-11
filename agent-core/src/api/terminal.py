import os
import sys
import asyncio
import logging
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse

from pathlib import Path

logger = logging.getLogger(__name__)

terminal_router = APIRouter()

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"


def get_terminal_html() -> str:
    template_path = TEMPLATES_DIR / "terminal.html"
    return template_path.read_text(encoding="utf-8")


TERMINAL_HTML = get_terminal_html()


@terminal_router.get("/terminal", response_class=HTMLResponse)
async def get_terminal_page():
    """Serves the interactive Web Terminal HTML UI."""
    return HTMLResponse(content=get_terminal_html())


@terminal_router.websocket("/ws/terminal")
async def websocket_terminal_endpoint(websocket: WebSocket):
    """Bridges browser WebSocket to a real interactive PTY shell (Linux/VPS)."""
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
            loop = asyncio.get_event_loop()
            while True:
                try:
                    data = await loop.run_in_executor(None, os.read, master_fd, 1024)
                    if not data:
                        break
                    await websocket.send_text(data.decode("utf-8", errors="replace"))
                except Exception:
                    break

        async def write_to_pty():
            while True:
                try:
                    msg = await websocket.receive_text()
                    os.write(master_fd, msg.encode("utf-8"))
                except WebSocketDisconnect:
                    break
                except Exception:
                    break

        pty_read_task = asyncio.create_task(read_from_pty())
        pty_write_task = asyncio.create_task(write_to_pty())

        done, pending = await asyncio.wait(
            [pty_read_task, pty_write_task],
            return_when=asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()

        try:
            os.close(master_fd)
            proc.terminate()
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

        done, pending = await asyncio.wait(
            [stdout_task, stdin_task],
            return_when=asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()
        try:
            proc.terminate()
        except Exception:
            pass
