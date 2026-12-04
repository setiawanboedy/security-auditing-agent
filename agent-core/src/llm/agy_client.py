import os
import asyncio
import logging
import shutil
import time
from pathlib import Path
from typing import Optional, Dict, Any, List

from ..config import settings
from .telemetry import emit_llm_trace, estimate_tokens, get_trace_context, llm_trace_context

logger = logging.getLogger(__name__)


class AgyClient:
    """LLM Client Adapter using Google Antigravity (AGY) terminal OAuth session.
    Supports either the `google-antigravity` Python SDK or CLI subprocess execution.
    """

    def __init__(self, cli_path: str = "agy", model: str = "gemini-3.8-flash"):
        self.cli_path = cli_path
        self.model = model
        self._sdk_available = False

        # Detect if google.antigravity SDK is installed
        try:
            import google.antigravity  # type: ignore # noqa: F401
            self._sdk_available = True
            logger.info(f"google-antigravity Python SDK detected (target model: {self.model}).")
        except ImportError:
            self._sdk_available = False
            logger.debug(f"google-antigravity SDK not found. Falling back to CLI subprocess (model: {self.model}).")

    async def _execute_via_sdk(self, prompt: str, system_instructions: Optional[str] = None) -> str:
        """Execute prompt using google.antigravity Python SDK."""
        from google.antigravity import Agent, LocalAgentConfig, CapabilitiesConfig  # type: ignore

        kwargs: Dict[str, Any] = {
            "system_instructions": system_instructions or "You are an expert AI security engineering assistant.",
            "capabilities": CapabilitiesConfig()
        }
        if self.model:
            kwargs["model"] = self.model

        config = LocalAgentConfig(**kwargs)

        full_response = []
        async with Agent(config) as agent:
            response = await agent.chat(prompt)
            async for token in response:
                full_response.append(token)

        return "".join(full_response)

    async def _execute_via_cli(self, prompt: str, system_instructions: Optional[str] = None) -> str:
        """Execute prompt by spawning the `agy` CLI binary."""
        if not shutil.which(self.cli_path):
            raise FileNotFoundError(
                f"Antigravity CLI '{self.cli_path}' not found in PATH. "
                "Ensure agy is installed and you have logged in via terminal (`agy`)."
            )

        full_prompt = prompt
        if system_instructions:
            full_prompt = f"System Instructions: {system_instructions}\n\nTask:\n{prompt}"

        # Prevent Linux execve [Errno 7] Argument list too long (MAX_ARG_STRLEN = 128KB)
        MAX_SAFE_ARG_CHARS = 95_000
        if len(full_prompt) > MAX_SAFE_ARG_CHARS:
            logger.warning(f"Full prompt length ({len(full_prompt)}) exceeds safe CLI argument limit. Truncating to {MAX_SAFE_ARG_CHARS} chars.")
            full_prompt = full_prompt[:MAX_SAFE_ARG_CHARS] + "\n\n/* [NOTE: Prompt truncated to fit system argument limits] */"

        cmd = [self.cli_path, "--print", full_prompt]
        if self.model:
            cmd.extend(["--model", self.model])
        cmd.extend(["--effort", "low", "--dangerously-skip-permissions"])

        logger.info(f"Dispatching query via AGY CLI: {self.cli_path} (model: {self.model}, effort: low)")

        # Ensure D-Bus and gnome-keyring are active if running on Linux without blocking the event loop
        try:
            from ..api.dashboard import ensure_dbus_and_keyring
            await asyncio.to_thread(ensure_dbus_and_keyring)
        except Exception:
            pass

        # Ensure CLI subprocess locates .gemini session tokens and persistent keyrings
        env = os.environ.copy()
        env["XDG_DATA_HOME"] = "/root/.local/share"
        for candidate_home in ["/app/workspace", getattr(settings, "workspace_path", "/app/workspace"), "/root"]:
            if (Path(candidate_home) / ".gemini").exists():
                env["HOME"] = candidate_home
                break

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env
        )
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(proc.communicate(), timeout=180)
        except (asyncio.CancelledError, asyncio.TimeoutError):
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass
            raise

        if proc.returncode != 0:
            err_msg = stderr_bytes.decode(errors="replace").strip()
            raise RuntimeError(f"AGY CLI returned error (exit code {proc.returncode}): {err_msg}")

        return stdout_bytes.decode(errors="replace").strip()

    async def run_prompt(self, prompt: str, system_instructions: Optional[str] = None) -> str:
        """Send prompt to Antigravity (tries SDK first, falls back to CLI) with telemetry tracking."""
        combined_prompt = f"{system_instructions or ''}\n{prompt}"
        prompt_tokens = estimate_tokens(combined_prompt)
        t0 = time.perf_counter()

        try:
            result: Optional[str] = None
            if self._sdk_available:
                try:
                    result = await self._execute_via_sdk(prompt, system_instructions)
                except Exception as e:
                    logger.warning(f"AGY SDK invocation failed: {e}. Falling back to CLI subprocess.")

            if result is None:
                result = await self._execute_via_cli(prompt, system_instructions)

            latency_ms = int((time.perf_counter() - t0) * 1000)
            await emit_llm_trace(
                provider="agy",
                model=self.model or "agy",
                prompt_tokens=prompt_tokens,
                completion_tokens=estimate_tokens(result),
                latency_ms=latency_ms,
                usage_source="estimated",
                status="success",
            )
            return result
        except Exception as e:
            latency_ms = int((time.perf_counter() - t0) * 1000)
            await emit_llm_trace(
                provider="agy",
                model=self.model or "agy",
                prompt_tokens=prompt_tokens,
                completion_tokens=0,
                latency_ms=latency_ms,
                usage_source="estimated",
                status="error",
                error_message=str(e),
            )
            raise

    async def check_reachability(
        self,
        package_name: str,
        vuln_description: str,
        code_snippets: List[str]
    ) -> Dict[str, Any]:
        """Triage whether a vulnerable dependency is actually used in the codebase."""
        system_prompt = (
            "You are a Senior Application Security Engineer. Your task is to analyze whether a reported "
            "vulnerable dependency/function is actively imported and reachable within the provided code snippets. "
            "Respond ONLY with a JSON object: {\"is_reachable\": bool, \"confidence\": float, \"reason\": str}."
        )

        snippets_text = "\n---\n".join(code_snippets) if code_snippets else "No direct imports found."
        user_prompt = (
            f"Vulnerability / Package: {package_name}\n"
            f"Description: {vuln_description}\n\n"
            f"Project Code References:\n{snippets_text}\n\n"
            "Is the vulnerable package/function reachable or imported?"
        )

        node_name = get_trace_context().get("node_name") or "reachability_triage"
        with llm_trace_context(node_name=node_name):
            response_text = await self.run_prompt(user_prompt, system_instructions=system_prompt)
        return {"raw": response_text}

    async def generate_code_patch(
        self,
        file_path: str,
        file_content: str,
        vuln_id: str,
        vuln_description: str,
        fixed_version: Optional[str] = None,
        test_failure_stderr: Optional[str] = None
    ) -> str:
        """Generate a minimal, secure code patch or dependency version bump using AGY."""
        system_prompt = (
            "You are an Autonomous Security Patch Engineering Agent. "
            "Your task is to fix the security vulnerability while preserving the existing code style and functionality. "
            "Follow the Rule of Least AST Mutation: touch ONLY the lines required to fix the issue or update the dependency. "
            "Do NOT add speculative code or unnecessary refactoring. "
            "CRITICAL: Output ONLY the complete revised file content wrapped in a single ``` code block. "
            "Do NOT output conversational preamble, explanations, reasoning steps, or intermediate snippet blocks."
        )

        user_prompt = (
            f"Target File: {file_path}\n"
            f"Vulnerability ID: {vuln_id}\n"
            f"Description: {vuln_description}\n"
        )
        if fixed_version:
            user_prompt += f"Recommended Fixed Version: {fixed_version}\n"

        if test_failure_stderr:
            user_prompt += (
                f"\n[ALERT - PREVIOUS PATCH ATTEMPT FAILED UNIT TESTS]\n"
                f"Test Error Output:\n{test_failure_stderr}\n"
                "Please analyze this test error and revise your fix so all tests pass.\n"
            )

        # Refuse full-file patch synthesis on oversized files instead of silently truncating & corrupting disk content
        MAX_SAFE_FILE_CHARS = 75_000
        if len(file_content) > MAX_SAFE_FILE_CHARS:
            raise ValueError(
                f"File '{file_path}' ({len(file_content)} chars) exceeds safe full-file patch limit "
                f"({MAX_SAFE_FILE_CHARS} chars). Refusing truncated overwrite."
            )

        user_prompt += f"\nCurrent File Content:\n```\n{file_content}\n```\n"

        ctx = get_trace_context()
        with llm_trace_context(
            node_name=ctx.get("node_name") or "patch_generation",
            vuln_id=ctx.get("vuln_id") or vuln_id,
        ):
            return await self.run_prompt(user_prompt, system_instructions=system_prompt)

    async def generate_adversarial_poc(
        self,
        file_path: str,
        vulnerable_content: str,
        patched_content: str,
        vuln_id: str,
        vuln_description: str,
        language: str,
        previous_failure: Optional[str] = None,
    ) -> str:
        """Generate a self-contained Red-to-Green adversarial security PoC test via AGY."""
        system_prompt = (
            "You are a Senior Offensive Security & AppSec Test Engineer. "
            "Write a minimal, deterministic, self-contained security regression test (PoC) "
            "using ONLY the target language's standard library (zero third-party packages, zero network calls). "
            "REQUIREMENTS:\n"
            "1. When executed against the VULNERABLE code, the script MUST FAIL (exit non-zero / raise assertion error) "
            "to prove the exploit or insecure behavior is reproduced (RED).\n"
            "2. When executed against the PATCHED code, the script MUST PASS (exit 0) to prove the vulnerability is neutralized (GREEN).\n"
            "3. Load or inspect the target file directly from the current working directory using its relative path.\n"
            "4. CRITICAL: Output ONLY the complete runnable test script wrapped in a single ``` code block, with no prose."
        )

        user_prompt = (
            f"Target File: {file_path}\n"
            f"Language: {language}\n"
            f"Vulnerability ID: {vuln_id}\n"
            f"Description: {vuln_description}\n"
        )
        if previous_failure:
            user_prompt += (
                f"\n[PREVIOUS POC ATTEMPT FAILED]\n{previous_failure}\n"
                "Revise the test so it fails reliably on the vulnerable version and passes on the patched version.\n"
            )

        user_prompt += (
            f"\n--- VULNERABLE FILE (MUST FAIL / RED) ---\n```\n{vulnerable_content[:12000]}\n```\n"
            f"\n--- PATCHED FILE (MUST PASS / GREEN) ---\n```\n{patched_content[:12000]}\n```\n"
        )

        ctx = get_trace_context()
        with llm_trace_context(
            node_name=ctx.get("node_name") or "adversarial_poc",
            vuln_id=ctx.get("vuln_id") or vuln_id,
        ):
            return await self.run_prompt(user_prompt, system_instructions=system_prompt)

