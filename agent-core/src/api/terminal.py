import os
import sys
import asyncio
import logging
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse

logger = logging.getLogger(__name__)

terminal_router = APIRouter()

TERMINAL_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AGY Web Terminal - Autonomous Security Bot</title>
    <!-- xterm.js CSS and JS from CDN -->
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.css" />
    <script src="https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/xterm-addon-web-links@0.9.0/lib/xterm-addon-web-links.js"></script>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            background-color: #0f172a;
            color: #f8fafc;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            height: 100vh;
            display: flex;
            flex-direction: column;
        }
        header {
            background-color: #1e293b;
            padding: 12px 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-bottom: 1px solid #334155;
        }
        .title-group {
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .badge {
            background-color: #0284c7;
            font-size: 11px;
            font-weight: 600;
            padding: 3px 8px;
            border-radius: 6px;
            text-transform: uppercase;
        }
        .actions {
            display: flex;
            gap: 10px;
        }
        .btn {
            background-color: #3b82f6;
            color: white;
            border: none;
            padding: 7px 14px;
            border-radius: 6px;
            font-size: 13px;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.2s;
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .btn:hover { background-color: #2563eb; }
        .btn-success { background-color: #10b981; }
        .btn-success:hover { background-color: #059669; }
        .btn-secondary { background-color: #475569; }
        .btn-secondary:hover { background-color: #334155; }
        #terminal-container {
            flex: 1;
            padding: 12px;
            background-color: #090d16;
            overflow: hidden;
        }
    </style>
</head>
<body>
    <header>
        <div class="title-group">
            <h2>🛡️ Autonomous Security Bot</h2>
            <span class="badge">AGY Console</span>
        </div>
        <div class="actions">
            <button class="btn btn-success" onclick="sendCommand('agy')">🔑 Launch AGY Login</button>
            <button class="btn" onclick="sendCommand('agy --help')">ℹ️ AGY Help</button>
            <button class="btn" onclick="sendCommand('git status')">🌿 Git Status</button>
            <button class="btn btn-secondary" onclick="clearTerm()">🧹 Clear</button>
        </div>
    </header>

    <div id="terminal-container"></div>

    <script>
        const term = new Terminal({
            theme: {
                background: '#090d16',
                foreground: '#e2e8f0',
                cursor: '#38bdf8',
                selectionBackground: '#1e3a8a'
            },
            fontFamily: 'Consolas, "Fira Code", monospace',
            fontSize: 14,
            cursorBlink: true
        });

        const fitAddon = new FitAddon.FitAddon();
        term.loadAddon(fitAddon);
        term.loadAddon(new WebLinksAddon.WebLinksAddon());

        const container = document.getElementById('terminal-container');
        term.open(container);
        fitAddon.fit();

        window.addEventListener('resize', () => fitAddon.fit());

        // Connect WebSocket
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const wsUrl = `${protocol}//${window.location.host}/ws/terminal`;
        const socket = new WebSocket(wsUrl);

        socket.onopen = () => {
            term.write('\\r\\n\\x1b[32m✔ Connected to AGY Web Terminal Shell.\\x1b[0m\\r\\n\\r\\n');
        };

        socket.onmessage = (event) => {
            term.write(event.data);
        };

        socket.onclose = () => {
            term.write('\\r\\n\\x1b[31m✖ Disconnected from terminal shell.\\x1b[0m\\r\\n');
        };

        socket.onerror = (err) => {
            term.write('\\r\\n\\x1b[31m⚠ WebSocket connection error.\\x1b[0m\\r\\n');
        };

        term.onData((data) => {
            if (socket.readyState === WebSocket.OPEN) {
                socket.send(data);
            }
        });

        function sendCommand(cmd) {
            if (socket.readyState === WebSocket.OPEN) {
                socket.send(cmd + '\\n');
            }
        }

        function clearTerm() {
            term.clear();
        }
    </script>
</body>
</html>
"""


@terminal_router.get("/terminal", response_class=HTMLResponse)
async def get_terminal_page():
    """Serves the interactive Web Terminal HTML UI."""
    return HTMLResponse(content=TERMINAL_HTML)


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

        shell = os.environ.get("SHELL", "/bin/bash")
        proc = await asyncio.create_subprocess_exec(
            shell,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True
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
        cmd = ["cmd.exe"]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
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
