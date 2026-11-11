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
        return bool(self.bot_token)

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
        reply_markup: Optional[Dict[str, Any]] = None
    ) -> Optional[Dict[str, Any]]:
        """Send message to a Telegram chat."""
        if not self.is_configured() or not self._http_client:
            return None
        try:
            payload: Dict[str, Any] = {
                "chat_id": chat_id,
                "text": text
            }
            if reply_markup:
                payload["reply_markup"] = reply_markup
            resp = await self._http_client.post(
                f"{self.api_base}/sendMessage",
                json=payload,
                timeout=10.0
            )
            if resp.status_code == 200:
                return resp.json()
            else:
                logger.warning(f"[TelegramBot] sendMessage returned {resp.status_code}: {resp.text}")
        except Exception as e:
            logger.warning(f"[TelegramBot] sendMessage exception: {e}")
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
        """Send HITL approval prompt with inline keyboard."""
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

        # Pattern 3: Fallback - most recent run with active remediation or verification
        for r_id, r_data in reversed(list(RUNS_STORE.items())):
            if r_data.get("is_verified") or r_data.get("state", {}).get("is_verified"):
                return r_id

        return None

    async def process_callback_query(self, cb: Dict[str, Any]):
        """Process an inline keyboard button click."""
        cb_id = cb.get("id")
        data = cb.get("data", "")
        from_user = cb.get("from", {})
        user_name = from_user.get("first_name") or from_user.get("username") or str(from_user.get("id"))
        chat_id = cb.get("message", {}).get("chat", {}).get("id") or self.default_chat_id

        logger.info(f"[TelegramBot] Received callback_query from {user_name}: data='{data}'")

        is_approve = data.upper().startswith("APPROVE")
        is_reject = data.upper().startswith("REJECT")

        # Step 1: Immediate acknowledgment within <100ms
        feedback_text = "Approval diterima! Sedang memproses PR..." if is_approve else "Remediasi ditolak."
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

        if is_approve:
            # Check if PR already exists
            existing_pr = run_data.get("pr_url") or run_data.get("state", {}).get("pr_url")
            if run_data.get("status") == "PR_CREATED" and existing_pr:
                await self.send_message(
                    chat_id=chat_id,
                    text=(
                        f"[INFO] Pull Request untuk {repo_name} ({run_id}) sudah dibuat sebelumnya:\n"
                        f"{existing_pr}"
                    )
                )
                return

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

        elif is_reject:
            run_data["status"] = "REJECTED"
            await persist_run(run_id)
            await self.send_message(
                chat_id=chat_id,
                text=f"[REJECTED] Remediasi untuk {repo_name} ({run_id}) telah ditolak oleh @{user_name}."
            )

    async def process_message(self, message: Dict[str, Any]):
        """Process incoming text commands."""
        text = message.get("text", "").strip()
        chat_id = message.get("chat", {}).get("id") or self.default_chat_id
        if not text:
            return

        if text.startswith("/status") or text.startswith("/runs"):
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

        elif text.startswith("/start") or text.startswith("/help"):
            help_msg = (
                "[AUTONOMOUS SECURITY AUDITING BOT]\n\n"
                "Bot ini mengotomasi audit keamanan kode, verifikasi patch sandbox, dan pengiriman Pull Request dengan Human-in-the-Loop (HITL).\n\n"
                "Perintah:\n"
                "- Klik tombol [APPROVE] Open PR untuk membuat Pull Request.\n"
                "- Klik tombol [REJECT] untuk membatalkan remedi.\n"
                "- /status : Lihat status pipeline runs terbaru.\n"
                "- /help : Menampilkan petunjuk ini."
            )
            await self.send_message(chat_id, help_msg)


# Global singleton instance
telegram_service = TelegramBotService()
