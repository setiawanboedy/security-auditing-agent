import asyncio
import logging
import os
import re
from typing import Dict, Any, Optional, List
import httpx

from .store import RUNS_STORE, persist_run
from ..schemas.state import SecurityAgentState

logger = logging.getLogger(__name__)


class TelegramBotService:
    """Asynchronous Telegram Bot Service supporting long-polling, callback queries,

    and Human-in-the-Loop (HITL) approval actions.
    """

    def __init__(self, nodes: Optional[Any] = None):
        self.nodes = nodes
        self.bot_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        self.default_chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
        self.api_base = f"https://api.telegram.org/bot{self.bot_token}"
        self._running = False
        self._task: Optional[asyncio.Task] = None
        self._offset: int = 0
        self._http_client: Optional[httpx.AsyncClient] = None

    def is_configured(self) -> bool:
        if not self.bot_token:
            env_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
            if env_token:
                self.bot_token = env_token
                self.api_base = f"https://api.telegram.org/bot{self.bot_token}"
        if not self.default_chat_id:
            env_chat = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
            if env_chat:
                self.default_chat_id = env_chat
        return bool(self.bot_token)

    def _is_authorized_chat(self, chat_id: Optional[str | int]) -> bool:
        """Fail-closed authorization: require TELEGRAM_CHAT_ID to be configured and match caller."""
        authorized_chat_id = (self.default_chat_id or os.environ.get("TELEGRAM_CHAT_ID", "")).strip()
        if not authorized_chat_id or chat_id is None:
            return False
        return str(chat_id) == str(authorized_chat_id)

    async def start(self):
        """Start the Telegram long-polling background worker."""
        if not self.is_configured():
            logger.info("[TelegramBot] TELEGRAM_BOT_TOKEN not configured. Polling disabled.")
            return

        if self._running:
            return

        self._running = True
        self._http_client = httpx.AsyncClient(timeout=35.0)

        # Clear any stale webhook to avoid 409 Conflict with getUpdates
        await self.delete_webhook()

        logger.info("[TelegramBot] Starting Telegram long-polling service...")
        self._task = asyncio.create_task(self._poll_loop())

    async def stop(self):
        """Stop the background worker cleanly."""
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        if self._http_client and not self._http_client.is_closed:
            await self._http_client.aclose()
        logger.info("[TelegramBot] Telegram long-polling service stopped.")

    async def delete_webhook(self):
        """Remove webhook so getUpdates polling works reliably."""
        if not self._http_client:
            return
        try:
            resp = await self._http_client.post(
                f"{self.api_base}/deleteWebhook",
                json={"drop_pending_updates": False},
                timeout=10.0
            )
            if resp.status_code == 200:
                logger.info("[TelegramBot] Active webhook cleared successfully for polling.")
        except Exception as e:
            logger.warning(f"[TelegramBot] Could not clear webhook: {e}")

    async def answer_callback_query(self, callback_query_id: str, text: str = "Diproses...") -> bool:
        """Immediately answers callback query to dismiss client-side spinning progress."""
        if not self.is_configured() or not self._http_client:
            return False
        try:
            resp = await self._http_client.post(
                f"{self.api_base}/answerCallbackQuery",
                json={
                    "callback_query_id": callback_query_id,
                    "text": text,
                    "show_alert": False
                },
                timeout=5.0
            )
            return resp.status_code == 200
        except Exception as e:
            logger.warning(f"[TelegramBot] answerCallbackQuery failed ({callback_query_id}): {e}")
            return False

    async def send_message(
        self,
        chat_id: str | int,
        text: str,
        reply_markup: Optional[Dict[str, Any]] = None,
        max_attempts: int = 3
    ) -> Optional[Dict[str, Any]]:
        """Send message to a Telegram chat with dedicated HTTP client and exponential retry backoff."""
        if not self.is_configured():
            logger.warning("[TelegramBot] Cannot sendMessage: TELEGRAM_BOT_TOKEN not configured.")
            return None

        payload: Dict[str, Any] = {
            "chat_id": chat_id,
            "text": text
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup

        url = f"{self.api_base}/sendMessage"
        for attempt in range(1, max(1, max_attempts) + 1):
            retry_delay = float(attempt)
            try:
                # Use dedicated client per send so long-polling getUpdates / stale sockets never block notifications
                async with httpx.AsyncClient(timeout=20.0) as client:
                    resp = await client.post(url, json=payload, timeout=20.0)

                if resp.status_code == 200:
                    return resp.json()

                # Do not retry deterministic 4xx client errors other than rate-limiting (429)
                if 400 <= resp.status_code < 500 and resp.status_code != 429:
                    logger.warning(f"[TelegramBot] sendMessage client error {resp.status_code}: {resp.text}")
                    return None

                if resp.status_code == 429:
                    try:
                        retry_delay = float(resp.json().get("parameters", {}).get("retry_after", retry_delay))
                    except Exception:
                        pass

                logger.warning(
                    f"[TelegramBot] sendMessage attempt {attempt}/{max_attempts} returned "
                    f"{resp.status_code}: {resp.text}"
                )
            except Exception as e:
                logger.warning(
                    f"[TelegramBot] sendMessage attempt {attempt}/{max_attempts} failed "
                    f"({type(e).__name__}: {e!r})"
                )

            if attempt < max_attempts:
                await asyncio.sleep(retry_delay)

        return None

    async def send_approval_prompt(
        self,
        chat_id: str | int,
        run_id: str,
        repo_name: str,
        vuln_id: str,
        severity: str,
        target_file: str
    ) -> Optional[Dict[str, Any]]:
        """Send HITL approval prompt with inline keyboard (Strict HITL mode)."""
        text = (
            f"[SECURITY ALERT] Security Finding Remediated & Verified\n\n"
            f"Repo: {repo_name}\n"
            f"Vulnerability: {vuln_id} ({severity})\n"
            f"File: {target_file}\n"
            f"Sandbox Test: [PASSED]\n\n"
            f"Approve opening Pull Request?"
        )
        reply_markup = {
            "inline_keyboard": [
                [
                    {"text": "[APPROVE] Open PR", "callback_data": f"APPROVE:{run_id}"},
                    {"text": "[REJECT]", "callback_data": f"REJECT:{run_id}"}
                ]
            ]
        }
        return await self.send_message(chat_id, text, reply_markup=reply_markup)

    async def send_pr_merge_prompt(
        self,
        chat_id: str | int,
        run_id: str,
        repo_name: str,
        vuln_id: str,
        severity: str,
        target_file: str,
        pr_url: str,
        pr_number: Optional[int] = None
    ) -> Optional[Dict[str, Any]]:
        """Send PR notification with inline keyboard to Approve & Merge or Close PR (Option A)."""
        pr_num_str = f"#{pr_number}" if pr_number else ""
        text = (
            f"[SECURITY ALERT] Pull Request {pr_num_str} Berhasil Dibuat\n\n"
            f"Repo: {repo_name}\n"
            f"Vulnerability: {vuln_id} ({severity})\n"
            f"File: {target_file}\n"
            f"Sandbox Test: [PASSED]\n"
            f"PR URL: {pr_url}\n\n"
            f"Pilih tindakan persetujuan:"
        )
        pr_callback_id = f"{run_id}:{pr_number}" if pr_number else run_id
        reply_markup = {
            "inline_keyboard": [
                [
                    {"text": "[APPROVE & MERGE]", "callback_data": f"MERGE:{pr_callback_id}"},
                    {"text": "[TINJAU PR]", "url": pr_url}
                ],
                [
                    {"text": "[CLOSE PR]", "callback_data": f"CLOSE:{pr_callback_id}"}
                ]
            ]
        }
        return await self.send_message(chat_id, text, reply_markup=reply_markup)

    async def _poll_loop(self):
        """Infinite polling loop fetching updates via getUpdates."""
        while self._running:
            try:
                url = f"{self.api_base}/getUpdates"
                params = {"offset": self._offset, "timeout": 20}
                resp = await self._http_client.get(url, params=params, timeout=30.0)
                if resp.status_code != 200:
                    logger.warning(f"[TelegramBot] getUpdates returned {resp.status_code}: {resp.text}")
                    await asyncio.sleep(5)
                    continue

                data = resp.json()
                if not data.get("ok"):
                    logger.warning(f"[TelegramBot] getUpdates error: {data}")
                    await asyncio.sleep(5)
                    continue

                updates = data.get("result", [])
                for update in updates:
                    update_id = update.get("update_id")
                    if update_id:
                        self._offset = update_id + 1

                    if "callback_query" in update:
                        asyncio.create_task(self.process_callback_query(update["callback_query"]))
                    elif "message" in update:
                        asyncio.create_task(self.process_message(update["message"]))

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.warning(f"[TelegramBot] Polling loop error: {e}")
                await asyncio.sleep(3)

    def _resolve_run_id(self, data: str) -> Optional[str]:
        """Resolve run_id from callback_data string."""
        # Check dummy / test callback
        if "test-run" in data:
            return "test-run"

        # Pattern 1: APPROVE:run-xxx or REJECT:run-xxx
        if ":" in data:
            parts = data.split(":")
            for p in parts[1:]:
                if p.startswith("run-") and p in RUNS_STORE:
                    return p
            for p in parts[1:]:
                if p.startswith("run-"):
                    return p
            if len(parts) >= 2 and parts[1] in RUNS_STORE:
                return parts[1]

        # Pattern 2: APPROVE_vuln_id or APPROVE_run-xxx
        if "_" in data:
            suffix = data.split("_", 1)[1].strip()
            if suffix in RUNS_STORE:
                return suffix
            # Match active_vuln in RUNS_STORE
            for r_id, r_data in reversed(list(RUNS_STORE.items())):
                state = r_data.get("state", {})
                active_vuln = state.get("active_vuln")
                v_id = ""
                if isinstance(active_vuln, dict):
                    v_id = active_vuln.get("vuln_id", "")
                elif hasattr(active_vuln, "vuln_id"):
                    v_id = getattr(active_vuln, "vuln_id", "")
                if v_id and (v_id == suffix or suffix in v_id or v_id in suffix):
                    return r_id

        # Do NOT fall back to an arbitrary recent verified run — clicking a stale button must never act on another repo.
        return None

    async def process_callback_query(self, cb: Dict[str, Any]):
        """Process an inline keyboard button click."""
        cb_id = cb.get("id")
        data = cb.get("data", "")
        from_user = cb.get("from", {})
        user_name = from_user.get("username") or from_user.get("first_name") or str(from_user.get("id"))
        chat_id = cb.get("message", {}).get("chat", {}).get("id")

        logger.info(f"[TelegramBot] Received callback_query from {user_name}: data='{data}'")

        # Security check: fail-closed caller authorization
        if not self._is_authorized_chat(chat_id):
            await self.answer_callback_query(cb_id, text="Akses tidak diizinkan.")
            return

        # Handle on-demand scan trigger via button click: SCAN:<repo_name>
        if data.startswith("SCAN:"):
            target_repo_name = data.split(":", 1)[1].strip()
            await self.answer_callback_query(cb_id, text=f"Memulai audit untuk {target_repo_name}...")
            await self._trigger_scan_by_name(chat_id, target_repo_name)
            return

        is_merge = data.upper().startswith("MERGE")
        is_close = data.upper().startswith("CLOSE")
        is_approve = data.upper().startswith("APPROVE")
        is_reject = data.upper().startswith("REJECT")

        # Step 1: Immediate acknowledgment within <100ms
        if is_merge:
            feedback_text = "Persetujuan diterima! Sedang me-merge Pull Request..."
        elif is_close:
            feedback_text = "Menutup Pull Request..."
        elif is_approve:
            feedback_text = "Approval diterima! Sedang memproses PR..."
        elif is_reject:
            feedback_text = "Remediasi ditolak."
        else:
            feedback_text = "Permintaan diproses."
        await self.answer_callback_query(cb_id, text=feedback_text)

        # Handle test runs
        if "test-run" in data:
            await self.send_message(
                chat_id=chat_id,
                text="[TEST OK] Tombol inline Telegram berfungsi dengan normal. Callback query berhasil diproses."
            )
            return

        # Step 2: Resolve target run_id
        run_id = self._resolve_run_id(data)
        if not run_id or run_id not in RUNS_STORE:
            await self.send_message(
                chat_id=chat_id,
                text=f"[NOTICE] Pipeline run untuk data '{data}' tidak ditemukan di memori sistem."
            )
            return

        run_data = RUNS_STORE[run_id]
        repo_name = run_data.get("repo_name", "repository")
        existing_pr = run_data.get("pr_url") or run_data.get("state", {}).get("pr_url")

        # Resolve PR number and repo owner
        pr_number = None
        parts = data.split(":")
        if len(parts) >= 3 and parts[2].isdigit():
            pr_number = int(parts[2])
        elif existing_pr and "/pull/" in existing_pr:
            try:
                pr_number = int(existing_pr.rstrip("/").split("/")[-1])
            except Exception:
                pr_number = None

        owner = "my-org"
        repo_url = run_data.get("repo_url", "")
        match = re.search(r"github\.com[/:]([\w\-]+)/([\w\-]+)", repo_url)
        if match:
            owner, repo_name = match.group(1), match.group(2).replace(".git", "")

        # Action Branch 1: MERGE PR (Option A) or APPROVE when PR already exists
        if is_merge or (is_approve and existing_pr):
            if run_data.get("status") == "PR_MERGED":
                await self.send_message(
                    chat_id=chat_id,
                    text=(
                        f"[INFO] Pull Request #{pr_number or ''} untuk {repo_name} ({run_id}) sudah di-merge sebelumnya:\n"
                        f"{existing_pr}"
                    )
                )
                return

            if not pr_number:
                await self.send_message(
                    chat_id=chat_id,
                    text=f"[ERROR] Nomor Pull Request untuk {repo_name} ({run_id}) tidak ditemukan. Silakan tinjau di GitHub: {existing_pr}"
                )
                return

            await self.send_message(
                chat_id=chat_id,
                text=f"[STATUS] Sedang me-merge Pull Request #{pr_number} ke branch main...\nDisetujui oleh: @{user_name}"
            )

            try:
                from ..vcs.github import GitHubClient
                gh = GitHubClient()
                merge_res = await gh.merge_pull_request(
                    repo_owner=owner,
                    repo_name=repo_name,
                    pull_number=pr_number,
                    commit_title=f"fix(security): merge remediation PR #{pr_number} approved by @{user_name}",
                    merge_method="squash"
                )

                if merge_res.get("merged"):
                    run_data["status"] = "PR_MERGED"
                    await persist_run(run_id)
                    sha_short = (merge_res.get("sha") or "")[:7]
                    await self.send_message(
                        chat_id=chat_id,
                        text=(
                            f"[SUCCESS] Pull Request #{pr_number} Berhasil Di-Merge!\n\n"
                            f"Repo: {repo_name}\n"
                            f"Run ID: {run_id}\n"
                            f"PR URL: {existing_pr}\n"
                            f"Commit SHA: {sha_short}\n"
                            f"Disetujui oleh: @{user_name}\n"
                            f"Status: PR_MERGED"
                        )
                    )
                else:
                    err_msg = merge_res.get("message", "Unknown error")
                    await self.send_message(
                        chat_id=chat_id,
                        text=f"[ERROR] Gagal me-merge Pull Request #{pr_number}: {err_msg}"
                    )
            except Exception as e:
                logger.error(f"[TelegramBot] Error merging PR for {run_id}: {e}", exc_info=True)
                await self.send_message(
                    chat_id=chat_id,
                    text=f"[ERROR] Terjadi kesalahan saat me-merge PR #{pr_number}: {str(e)}"
                )

        # Action Branch 2: CLOSE PR or REJECT when PR already exists
        elif is_close or (is_reject and existing_pr):
            if not pr_number:
                run_data["status"] = "REJECTED"
                await persist_run(run_id)
                await self.send_message(
                    chat_id=chat_id,
                    text=f"[REJECTED] Remediasi untuk {repo_name} ({run_id}) telah ditolak oleh @{user_name}."
                )
                return

            try:
                from ..vcs.github import GitHubClient
                gh = GitHubClient()
                close_res = await gh.close_pull_request(
                    repo_owner=owner,
                    repo_name=repo_name,
                    pull_number=pr_number
                )
                run_data["status"] = "PR_CLOSED"
                await persist_run(run_id)
                if close_res.get("closed"):
                    await self.send_message(
                        chat_id=chat_id,
                        text=f"[CLOSED] Pull Request #{pr_number} untuk {repo_name} ({run_id}) berhasil ditutup oleh @{user_name}."
                    )
                else:
                    await self.send_message(
                        chat_id=chat_id,
                        text=f"[NOTICE] Status Pull Request #{pr_number} ditandai ditolak: {close_res.get('message', '')}"
                    )
            except Exception as e:
                logger.error(f"[TelegramBot] Error closing PR for {run_id}: {e}", exc_info=True)
                await self.send_message(
                    chat_id=chat_id,
                    text=f"[ERROR] Terjadi kesalahan saat menutup PR #{pr_number}: {str(e)}"
                )

        # Action Branch 3: APPROVE when NO PR exists yet (Strict HITL mode)
        elif is_approve:
            await self.send_message(
                chat_id=chat_id,
                text=f"[STATUS] Menyiapkan Git branch dan Pull Request untuk {repo_name} ({run_id})...\nDisetujui oleh: @{user_name}"
            )

            try:
                current_state_dict = dict(run_data.get("state", {}))
                current_state_dict["run_id"] = run_id
                current_state_dict["human_approved"] = True

                nodes_instance = self.nodes
                if not nodes_instance:
                    from ..graph.nodes import SecurityAgentNodes
                    nodes_instance = SecurityAgentNodes()

                delivery_res = await nodes_instance.pr_delivery_node(current_state_dict)
                pr_url = delivery_res.get("pr_url")

                run_data["pr_url"] = pr_url
                run_data["status"] = "PR_CREATED"
                await persist_run(run_id)

                await self.send_message(
                    chat_id=chat_id,
                    text=(
                        f"[SUCCESS] Pull Request Berhasil Dibuat!\n\n"
                        f"Repo: {repo_name}\n"
                        f"Run ID: {run_id}\n"
                        f"PR URL: {pr_url}\n"
                        f"Status: PR_CREATED"
                    )
                )
            except Exception as e:
                logger.error(f"[TelegramBot] Error delivering PR for {run_id}: {e}", exc_info=True)
                await self.send_message(
                    chat_id=chat_id,
                    text=f"[ERROR] Gagal membuat Pull Request untuk {run_id}: {str(e)}"
                )

        # Action Branch 4: REJECT when NO PR exists yet
        elif is_reject:
            run_data["status"] = "REJECTED"
            await persist_run(run_id)
            await self.send_message(
                chat_id=chat_id,
                text=f"[REJECTED] Remediasi untuk {repo_name} ({run_id}) telah ditolak oleh @{user_name}."
            )

    async def _trigger_scan_by_name(self, chat_id: str | int, target_repo: str, branch: Optional[str] = None):
        """Helper to resolve a target repo and trigger dispatch_single_scan."""
        from .github_routes import list_github_repositories
        from ..db.schedule_db import get_scheduled_repositories
        from .main import dispatch_single_scan

        matched_url = None
        matched_name = target_repo
        matched_branch = branch or "main"

        # Check if user passed full URL
        if target_repo.startswith(("http://", "https://", "git@")):
            matched_url = target_repo
            matched_name = target_repo.rstrip("/").split("/")[-1].replace(".git", "")
        else:
            # Search in connected GitHub repos
            gh_repos = await list_github_repositories()
            for r in gh_repos:
                if r.get("name", "").lower() == target_repo.lower():
                    matched_url = r.get("clone_url")
                    matched_name = r.get("name")
                    matched_branch = branch or r.get("default_branch", "main")
                    break

            # If still not found, search in scheduled_repositories
            if not matched_url:
                sched_repos = await get_scheduled_repositories()
                for r in sched_repos:
                    if r.get("repo_name", "").lower() == target_repo.lower():
                        matched_url = r.get("repo_url")
                        matched_name = r.get("repo_name")
                        matched_branch = branch or r.get("default_branch", "main")
                        break

        if not matched_url:
            await self.send_message(
                chat_id=chat_id,
                text=(
                    f"[ERROR] Repository '{target_repo}' tidak ditemukan di akun GitHub yang terhubung.\n\n"
                    f"Tips: Gunakan nama repository yang tepat atau URL lengkap Git:\n"
                    f"/scan https://github.com/owner/repo.git"
                )
            )
            return

        try:
            res = await dispatch_single_scan(repo_url=matched_url, target_branch=matched_branch)
            run_id = res.get("run_id", "unknown")
            await self.send_message(
                chat_id=chat_id,
                text=(
                    f"[AUDIT DIMULAI]\n\n"
                    f"Repo: {matched_name}\n"
                    f"Branch: {matched_branch}\n"
                    f"Run ID: {run_id}\n\n"
                    f"Audit keamanan otonom sedang diproses di sandbox Docker. Anda akan menerima notifikasi hasil setelah pengujian selesai."
                )
            )
        except Exception as e:
            logger.error(f"[TelegramBot] Error dispatching scan for {target_repo}: {e}", exc_info=True)
            await self.send_message(
                chat_id=chat_id,
                text=f"[ERROR] Gagal memulai audit untuk '{target_repo}': {str(e)}"
            )

    async def _handle_scan_command(self, chat_id: str | int, text: str):
        """Handle /scan or /audit command with interactive keyboard or target argument."""
        parts = text.split()
        # Case 1: /scan scheduled or /scan all
        if len(parts) >= 2 and parts[1].lower() in ("scheduled", "all", "berkala"):
            from .main import dispatch_scheduled_scans
            res = await dispatch_scheduled_scans()
            count = res.get("dispatched_count", 0)
            if count == 0:
                await self.send_message(
                    chat_id=chat_id,
                    text="[INFO] Tidak ada repository aktif dalam jadwal. Silakan centang repository target di Dashboard UI."
                )
            else:
                run_list = ", ".join([r.get("run_id", "") for r in res.get("runs", [])[:5]])
                await self.send_message(
                    chat_id=chat_id,
                    text=f"[AUDIT BERKALA DIMULAI] Berhasil memicu audit untuk {count} repository terjadwal:\nRuns: {run_list}"
                )
            return

        # Case 2: /scan <target_repo> [branch]
        if len(parts) >= 2:
            target = parts[1]
            branch = parts[2] if len(parts) >= 3 else None
            await self._trigger_scan_by_name(chat_id, target, branch)
            return

        # Case 3: /scan without arguments -> Interactive Repo Picker via Inline Keyboard
        from .github_routes import list_github_repositories
        from ..db.schedule_db import get_active_scheduled_repositories

        repos = await list_github_repositories()
        if not repos:
            sched = await get_active_scheduled_repositories()
            repos = [{"name": s["repo_name"], "default_branch": s["default_branch"]} for s in sched]

        if not repos:
            await self.send_message(
                chat_id=chat_id,
                text=(
                    "[PILIH REPOSITORY]\n\n"
                    "Belum ada repository GitHub yang terhubung.\n"
                    "Silakan hubungkan akun GitHub di Dashboard UI, atau ketik langsung:\n"
                    "/scan <git_url> [branch]"
                )
            )
            return

        # Build inline keyboard buttons (max 8 repos, 2 per row)
        buttons = []
        current_row = []
        for r in repos[:8]:
            repo_name = r.get("name")
            current_row.append({"text": repo_name, "callback_data": f"SCAN:{repo_name}"})
            if len(current_row) == 2:
                buttons.append(current_row)
                current_row = []
        if current_row:
            buttons.append(current_row)

        reply_markup = {"inline_keyboard": buttons}
        await self.send_message(
            chat_id=chat_id,
            text=(
                "[PILIH REPOSITORY UNTUK AUDIT]\n\n"
                "Pilih salah satu repository di bawah untuk langsung memulai audit keamanan, "
                "atau kirim perintah manual:\n/scan <nama_repo_atau_url> [branch]"
            ),
            reply_markup=reply_markup
        )

    async def _handle_scheduled_command(self, chat_id: str | int):
        """List active scheduled repositories."""
        from ..db.schedule_db import get_active_scheduled_repositories
        active_repos = await get_active_scheduled_repositories()
        if not active_repos:
            await self.send_message(
                chat_id=chat_id,
                text="[INFO] Belum ada repository yang diaktifkan dalam jadwal berkala. Silakan centang repository di Dashboard UI."
            )
            return

        lines = ["[DAFTAR REPOSITORY TERJADWAL AKTIF]"]
        for r in active_repos:
            status = r.get("last_status") or "Belum di-scan"
            last_time = r.get("last_scanned_at") or "-"
            lines.append(f"- {r['repo_name']} ({r['default_branch']})\n  Status: {status} | Waktu: {last_time}")

        lines.append("\nKetik /scan scheduled untuk memulai pemindaian batch sekarang.")
        await self.send_message(chat_id=chat_id, text="\n".join(lines))

    async def _handle_stop_command(self, chat_id: str | int, text: str):
        """Stop an ongoing pipeline run."""
        from .main import stop_pipeline_run
        parts = text.split()
        target_id = parts[1] if len(parts) >= 2 else None
        res = await stop_pipeline_run(target_id)
        msg = res.get("message", "Operasi selesai.")
        await self.send_message(chat_id=chat_id, text=f"[STOP PIPELINE] {msg}")

    async def process_message(self, message: Dict[str, Any]):
        """Process incoming text commands."""
        text = message.get("text", "").strip()
        chat_id = message.get("chat", {}).get("id")
        if not text:
            return

        # Security check: fail-closed caller authorization
        if not self._is_authorized_chat(chat_id):
            if chat_id is not None:
                await self.send_message(chat_id, "[ACCESS DENIED] Akun Telegram ini tidak memiliki otorisasi.")
            return

        lower_text = text.lower()

        if lower_text.startswith("/status") or lower_text.startswith("/runs"):
            recent_runs = list(reversed(list(RUNS_STORE.values())))[:5]
            if not recent_runs:
                await self.send_message(chat_id, "[STATUS] Belum ada pipeline run yang tercatat.")
                return

            lines = ["[STATUS] Ringkasan Pipeline Runs Terbaru:"]
            for r in recent_runs:
                r_id = r.get("run_id", "unknown")
                repo = r.get("repo_name", "unknown")
                status = r.get("status", "UNKNOWN")
                pr = r.get("pr_url") or "-"
                lines.append(f"- {repo} ({r_id}): {status}\n  PR: {pr}")

            await self.send_message(chat_id, "\n\n".join(lines))

        elif lower_text.startswith("/scan") or lower_text.startswith("/audit"):
            await self._handle_scan_command(chat_id, text)

        elif lower_text.startswith("/scheduled") or lower_text.startswith("/repos"):
            await self._handle_scheduled_command(chat_id)

        elif lower_text.startswith("/stop"):
            await self._handle_stop_command(chat_id, text)

        elif lower_text.startswith("/start") or lower_text.startswith("/help"):
            help_msg = (
                "[AUTONOMOUS SECURITY AUDITING BOT]\n\n"
                "Bot ini mengotomasi audit keamanan kode, verifikasi patch sandbox, dan pengiriman Pull Request dengan Human-in-the-Loop (HITL).\n\n"
                "Perintah Utama:\n"
                "- /scan : Tampilkan tombol pilihan repo untuk memulai audit\n"
                "- /scan <nama_repo> [branch] : Mulai audit untuk repo tertentu\n"
                "- /scan scheduled : Mulai audit batch untuk semua repo terjadwal\n"
                "- /scheduled : Lihat daftar repository yang dijadwalkan berkala\n"
                "- /status : Cek status dan riwayat pipeline run terbaru\n"
                "- /stop : Hentikan pipeline audit yang sedang berjalan\n"
                "- /help : Tampilkan petunjuk ini\n\n"
                "Saat audit selesai dan terverifikasi di sandbox, bot akan mengirimkan prompt [APPROVE] / [REJECT]."
            )
            await self.send_message(chat_id, help_msg)


# Global singleton instance
telegram_service = TelegramBotService()

