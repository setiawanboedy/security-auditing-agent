import httpx
import logging
from typing import Optional, Dict, Any, List

from ..config import settings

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

        async with httpx.AsyncClient(timeout=120.0) as client:
            try:
                response = await client.post(url, json=payload, headers=headers)
                response.raise_for_status()
                data = response.json()
                return data["choices"][0]["message"]["content"]
            except httpx.HTTPStatusError as e:
                logger.error(f"LiteLLM returned error status {e.response.status_code}: {e.response.text}")
                raise
            except Exception as e:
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

        return await self.chat_completion(
            model="patch-model",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            temperature=0.1
        )


def create_llm_client():
    """Factory creating LLM client based on configured provider (litellm or agy)."""
    if getattr(settings, "llm_provider", "litellm").lower() == "agy":
        from .agy_client import AgyClient
        logger.info(f"Initializing Antigravity (AGY) LLM client adapter with model: {settings.agy_model}")
        return AgyClient(cli_path=settings.agy_cli_path, model=settings.agy_model)

    return LiteLLMClient()
