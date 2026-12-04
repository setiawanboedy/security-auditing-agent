import contextvars
import logging
from contextlib import contextmanager
from typing import Any, Dict, Iterator, Optional, Tuple

from ..db.trace_db import record_llm_trace

logger = logging.getLogger(__name__)

_TRACE_CTX: contextvars.ContextVar[Dict[str, Optional[str]]] = contextvars.ContextVar(
    "llm_trace_context",
    default={},
)

# Indicative USD pricing per 1,000,000 tokens: (input_per_1m, output_per_1m)
MODEL_PRICING_PER_1M: Dict[str, Tuple[float, float]] = {
    "gemini-3.8-flash": (0.15, 0.60),
    "gemini-2.5-flash": (0.15, 0.60),
    "gemini-2.0-flash": (0.10, 0.40),
    "triage-model": (0.15, 0.60),
    "patch-model": (0.15, 0.60),
    "claude-3-5-sonnet": (3.00, 15.00),
    "claude-sonnet": (3.00, 15.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "ollama": (0.0, 0.0),
    "qwen": (0.0, 0.0),
    "llama": (0.0, 0.0),
}
DEFAULT_PRICING_PER_1M: Tuple[float, float] = (0.15, 0.60)


def get_trace_context() -> Dict[str, Optional[str]]:
    """Return a shallow copy of the current coroutine's LLM trace metadata."""
    return dict(_TRACE_CTX.get() or {})


@contextmanager
def llm_trace_context(
    run_id: Optional[str] = None,
    repo_name: Optional[str] = None,
    node_name: Optional[str] = None,
    vuln_id: Optional[str] = None,
) -> Iterator[Dict[str, Optional[str]]]:
    """Bind pipeline execution metadata to the active asyncio task for LLM telemetry."""
    merged = get_trace_context()
    if run_id is not None:
        merged["run_id"] = run_id
    if repo_name is not None:
        merged["repo_name"] = repo_name
    if node_name is not None:
        merged["node_name"] = node_name
    if vuln_id is not None:
        merged["vuln_id"] = vuln_id

    token = _TRACE_CTX.set(merged)
    try:
        yield merged
    finally:
        _TRACE_CTX.reset(token)


def estimate_tokens(text: Optional[str]) -> int:
    """Lightweight char-based token estimator (~4 chars/token) with zero tokenizer overhead."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def estimate_cost_usd(model: Optional[str], prompt_tokens: int, completion_tokens: int) -> float:
    """Estimate USD cost from token counts using indicative per-1M token model pricing."""
    model_key = (model or "").strip().lower()
    in_rate, out_rate = DEFAULT_PRICING_PER_1M

    if model_key in MODEL_PRICING_PER_1M:
        in_rate, out_rate = MODEL_PRICING_PER_1M[model_key]
    else:
        for prefix, rates in MODEL_PRICING_PER_1M.items():
            if prefix in model_key:
                in_rate, out_rate = rates
                break

    cost = (max(0, prompt_tokens) / 1_000_000.0) * in_rate + (
        max(0, completion_tokens) / 1_000_000.0
    ) * out_rate
    return round(cost, 8)


async def emit_llm_trace(
    *,
    provider: str,
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    latency_ms: int,
    usage_source: str = "estimated",
    status: str = "success",
    error_message: Optional[str] = None,
    default_node_name: str = "llm_call",
) -> Optional[Dict[str, Any]]:
    """Safely record an LLM call trace enriched with active pipeline context."""
    ctx = get_trace_context()
    node_name = ctx.get("node_name") or default_node_name
    total_tokens = max(0, int(prompt_tokens)) + max(0, int(completion_tokens))
    cost_usd = estimate_cost_usd(model, prompt_tokens, completion_tokens)

    payload: Dict[str, Any] = {
        "run_id": ctx.get("run_id"),
        "repo_name": ctx.get("repo_name"),
        "node_name": node_name,
        "provider": provider,
        "model": model,
        "vuln_id": ctx.get("vuln_id"),
        "prompt_tokens": max(0, int(prompt_tokens)),
        "completion_tokens": max(0, int(completion_tokens)),
        "total_tokens": total_tokens,
        "usage_source": usage_source,
        "latency_ms": max(0, int(latency_ms)),
        "estimated_cost_usd": cost_usd,
        "status": status,
        "error_message": (str(error_message)[:500] if error_message else None),
    }

    try:
        return await record_llm_trace(payload)
    except Exception as exc:
        logger.debug(f"Ignoring telemetry recording error: {exc}")
        return None
