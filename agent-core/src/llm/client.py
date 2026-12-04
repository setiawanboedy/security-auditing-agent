import httpx
import logging
import time
from typing import Optional, Dict, Any, List

from ..config import settings
from .telemetry import emit_llm_trace, estimate_tokens, get_trace_context, llm_trace_context

logger = logging.getLogger(__name__)


class LiteLLMClient:
    """Client for communicating with the LiteLLM Proxy Gateway."""

    def __init__(self, endpoint: Optional[str] = None, api_key: Optional[str] = None):
        self.endpoint = (endpoint or settings.litellm_endpoint).rstrip("/")
        self.api_key = api_key or settings.litellm_master_key or "default_key"

    async def chat_completion(
        self,
        model: str,
        messages: List[Dict[str, str]],
        temperature: float = 0.2,
        max_tokens: int = 4096,
        response_format: Optional[Dict[str, Any]] = None
    ) -> str:
        """Call LiteLLM /v1/chat/completions endpoint."""
        url = f"{self.endpoint}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        payload = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens
        }
        if response_format:
            payload["response_format"] = response_format

        prompt_text = "\n".join(str(m.get("content", "")) for m in messages)
        t0 = time.perf_counter()

        async with httpx.AsyncClient(timeout=120.0) as client:
            try:
                response = await client.post(url, json=payload, headers=headers)
                response.raise_for_status()
                data = response.json()
                content = data["choices"][0]["message"]["content"]
                latency_ms = int((time.perf_counter() - t0) * 1000)

                usage = data.get("usage") or {}
                if usage.get("prompt_tokens") is not None or usage.get("completion_tokens") is not None:
                    prompt_tokens = int(usage.get("prompt_tokens") or 0)
                    completion_tokens = int(usage.get("completion_tokens") or 0)
                    usage_source = "exact"
                else:
                    prompt_tokens = estimate_tokens(prompt_text)
                    completion_tokens = estimate_tokens(content)
                    usage_source = "estimated"

                await emit_llm_trace(
                    provider="litellm",
                    model=str(data.get("model") or model),
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    latency_ms=latency_ms,
                    usage_source=usage_source,
                    status="success",
                )
                return content
            except httpx.HTTPStatusError as e:
                latency_ms = int((time.perf_counter() - t0) * 1000)
                await emit_llm_trace(
                    provider="litellm",
                    model=model,
                    prompt_tokens=estimate_tokens(prompt_text),
                    completion_tokens=0,
                    latency_ms=latency_ms,
                    usage_source="estimated",
                    status="error",
                    error_message=f"HTTP {e.response.status_code}: {e.response.text}",
                )
                logger.error(f"LiteLLM returned error status {e.response.status_code}: {e.response.text}")
                raise
            except Exception as e:
                latency_ms = int((time.perf_counter() - t0) * 1000)
                await emit_llm_trace(
                    provider="litellm",
                    model=model,
                    prompt_tokens=estimate_tokens(prompt_text),
                    completion_tokens=0,
                    latency_ms=latency_ms,
                    usage_source="estimated",
                    status="error",
                    error_message=str(e),
                )
                logger.error(f"Failed to communicate with LiteLLM proxy: {e}")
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
            response_text = await self.chat_completion(
                model="triage-model",
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                temperature=0.0
            )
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
        """Generate a minimal, secure code patch or dependency version bump."""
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

        user_prompt += f"\nCurrent File Content:\n```\n{file_content}\n```\n"

        ctx = get_trace_context()
        with llm_trace_context(
            node_name=ctx.get("node_name") or "patch_generation",
            vuln_id=ctx.get("vuln_id") or vuln_id,
        ):
            return await self.chat_completion(
                model="patch-model",
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                temperature=0.1
            )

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
        """Generate a self-contained Red-to-Green adversarial security PoC test for SAST findings."""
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
            return await self.chat_completion(
                model="patch-model",
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.1,
            )


def create_llm_client():
    """Factory creating LLM client based on configured provider (litellm or agy)."""
    if getattr(settings, "llm_provider", "litellm").lower() == "agy":
        from .agy_client import AgyClient
        logger.info(f"Initializing Antigravity (AGY) LLM client adapter with model: {settings.agy_model}")
        return AgyClient(cli_path=settings.agy_cli_path, model=settings.agy_model)

    return LiteLLMClient()
