import logging
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List

from .pipeline_db import get_db_pool

logger = logging.getLogger(__name__)

MAX_IN_MEMORY_TRACES = 500
RECENT_TRACES: Deque[Dict[str, Any]] = deque(maxlen=MAX_IN_MEMORY_TRACES)


def clear_in_memory_traces() -> None:
    """Clear in-memory LLM trace buffer (useful in unit tests)."""
    RECENT_TRACES.clear()


async def init_trace_table() -> None:
    """Create llm_traces table and indexes if they do not exist."""
    pool = await get_db_pool()
    if not pool:
        logger.warning("PostgreSQL not available. Operating with in-memory LLM trace buffer.")
        return

    schema_sql = """
    CREATE TABLE IF NOT EXISTS llm_traces (
        id SERIAL PRIMARY KEY,
        run_id VARCHAR(64),
        repo_name VARCHAR(255),
        node_name VARCHAR(64) NOT NULL,
        provider VARCHAR(32) NOT NULL,
        model VARCHAR(128) NOT NULL,
        vuln_id VARCHAR(128),
        prompt_tokens INTEGER NOT NULL DEFAULT 0,
        completion_tokens INTEGER NOT NULL DEFAULT 0,
        total_tokens INTEGER NOT NULL DEFAULT 0,
        usage_source VARCHAR(16) NOT NULL DEFAULT 'estimated',
        latency_ms INTEGER NOT NULL DEFAULT 0,
        estimated_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
        status VARCHAR(32) NOT NULL DEFAULT 'success',
        error_message TEXT,
        created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_llm_traces_run_id ON llm_traces(run_id);
    CREATE INDEX IF NOT EXISTS idx_llm_traces_created_at ON llm_traces(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_llm_traces_node_name ON llm_traces(node_name);
    """
    try:
        async with pool.acquire() as conn:
            await conn.execute(schema_sql)
        logger.info("Initialized PostgreSQL table 'llm_traces' successfully.")
    except Exception as e:
        logger.warning(f"Failed to initialize llm_traces table: {e}")


def _normalize_trace(trace: Dict[str, Any]) -> Dict[str, Any]:
    prompt_tokens = max(0, int(trace.get("prompt_tokens") or 0))
    completion_tokens = max(0, int(trace.get("completion_tokens") or 0))
    total_tokens = max(0, int(trace.get("total_tokens") or (prompt_tokens + completion_tokens)))
    created_at = trace.get("created_at")
    if isinstance(created_at, datetime):
        created_at_iso = created_at.isoformat()
    elif isinstance(created_at, str) and created_at:
        created_at_iso = created_at
    else:
        created_at_iso = datetime.now(timezone.utc).isoformat()

    return {
        "run_id": trace.get("run_id"),
        "repo_name": trace.get("repo_name"),
        "node_name": str(trace.get("node_name") or "unknown"),
        "provider": str(trace.get("provider") or "unknown"),
        "model": str(trace.get("model") or "unknown"),
        "vuln_id": trace.get("vuln_id"),
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
        "usage_source": str(trace.get("usage_source") or "estimated"),
        "latency_ms": max(0, int(trace.get("latency_ms") or 0)),
        "estimated_cost_usd": round(float(trace.get("estimated_cost_usd") or 0.0), 8),
        "status": str(trace.get("status") or "success"),
        "error_message": trace.get("error_message"),
        "created_at": created_at_iso,
    }


async def record_llm_trace(trace: Dict[str, Any]) -> Dict[str, Any]:
    """Record a single LLM invocation trace in memory and persist to PostgreSQL if available."""
    normalized = _normalize_trace(trace)
    RECENT_TRACES.append(normalized)

    pool = await get_db_pool()
    if not pool:
        return normalized

    query = """
    INSERT INTO llm_traces (
        run_id, repo_name, node_name, provider, model, vuln_id,
        prompt_tokens, completion_tokens, total_tokens, usage_source,
        latency_ms, estimated_cost_usd, status, error_message
    ) VALUES (
        $1, $2, $3, $4, $5, $6,
        $7, $8, $9, $10,
        $11, $12, $13, $14
    );
    """
    try:
        async with pool.acquire() as conn:
            await conn.execute(
                query,
                normalized["run_id"],
                normalized["repo_name"],
                normalized["node_name"],
                normalized["provider"],
                normalized["model"],
                normalized["vuln_id"],
                normalized["prompt_tokens"],
                normalized["completion_tokens"],
                normalized["total_tokens"],
                normalized["usage_source"],
                normalized["latency_ms"],
                normalized["estimated_cost_usd"],
                normalized["status"],
                normalized["error_message"],
            )
    except Exception as e:
        logger.warning(f"Failed to persist llm_trace to PostgreSQL: {e}")

    return normalized


def _row_to_trace(row: Any) -> Dict[str, Any]:
    created_at = row.get("created_at") if isinstance(row, dict) else row["created_at"]
    return _normalize_trace(
        {
            "run_id": row["run_id"],
            "repo_name": row["repo_name"],
            "node_name": row["node_name"],
            "provider": row["provider"],
            "model": row["model"],
            "vuln_id": row["vuln_id"],
            "prompt_tokens": row["prompt_tokens"],
            "completion_tokens": row["completion_tokens"],
            "total_tokens": row["total_tokens"],
            "usage_source": row["usage_source"],
            "latency_ms": row["latency_ms"],
            "estimated_cost_usd": row["estimated_cost_usd"],
            "status": row["status"],
            "error_message": row["error_message"],
            "created_at": created_at,
        }
    )


async def get_traces_for_run(run_id: str) -> List[Dict[str, Any]]:
    """Return ordered LLM traces recorded for a specific pipeline run."""
    pool = await get_db_pool()
    if pool:
        query = """
        SELECT run_id, repo_name, node_name, provider, model, vuln_id,
               prompt_tokens, completion_tokens, total_tokens, usage_source,
               latency_ms, estimated_cost_usd, status, error_message, created_at
        FROM llm_traces
        WHERE run_id = $1
        ORDER BY created_at ASC, id ASC;
        """
        try:
            async with pool.acquire() as conn:
                rows = await conn.fetch(query, run_id)
            return [_row_to_trace(r) for r in rows]
        except Exception as e:
            logger.warning(f"Failed to query llm_traces for run {run_id}: {e}")

    return [t for t in RECENT_TRACES if t.get("run_id") == run_id]


def aggregate_traces(traces: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute summary KPIs, latency percentiles, and per-node / per-model breakdowns."""
    total_calls = len(traces)
    if total_calls == 0:
        return {
            "total_calls": 0,
            "success_calls": 0,
            "error_calls": 0,
            "success_rate": 0.0,
            "total_prompt_tokens": 0,
            "total_completion_tokens": 0,
            "total_tokens": 0,
            "total_cost_usd": 0.0,
            "avg_latency_ms": 0.0,
            "p95_latency_ms": 0,
            "by_node": [],
            "by_model": [],
            "recent_traces": [],
        }

    success_calls = sum(1 for t in traces if t.get("status") == "success")
    error_calls = total_calls - success_calls
    total_prompt = sum(int(t.get("prompt_tokens") or 0) for t in traces)
    total_completion = sum(int(t.get("completion_tokens") or 0) for t in traces)
    total_tokens = sum(int(t.get("total_tokens") or 0) for t in traces)
    total_cost = sum(float(t.get("estimated_cost_usd") or 0.0) for t in traces)

    latencies = sorted(int(t.get("latency_ms") or 0) for t in traces)
    avg_latency = round(sum(latencies) / total_calls, 1)
    p95_idx = min(total_calls - 1, max(0, int(0.95 * (total_calls - 1))))
    p95_latency = latencies[p95_idx]

    node_map: Dict[str, Dict[str, Any]] = {}
    model_map: Dict[str, Dict[str, Any]] = {}

    for t in traces:
        node = str(t.get("node_name") or "unknown")
        n_entry = node_map.setdefault(
            node,
            {
                "node_name": node,
                "calls": 0,
                "error_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "total_latency_ms": 0,
                "total_cost_usd": 0.0,
            },
        )
        n_entry["calls"] += 1
        if t.get("status") != "success":
            n_entry["error_calls"] += 1
        n_entry["prompt_tokens"] += int(t.get("prompt_tokens") or 0)
        n_entry["completion_tokens"] += int(t.get("completion_tokens") or 0)
        n_entry["total_tokens"] += int(t.get("total_tokens") or 0)
        n_entry["total_latency_ms"] += int(t.get("latency_ms") or 0)
        n_entry["total_cost_usd"] += float(t.get("estimated_cost_usd") or 0.0)

        provider = str(t.get("provider") or "unknown")
        model = str(t.get("model") or "unknown")
        m_key = f"{provider}::{model}"
        m_entry = model_map.setdefault(
            m_key,
            {
                "provider": provider,
                "model": model,
                "calls": 0,
                "error_calls": 0,
                "total_tokens": 0,
                "total_latency_ms": 0,
                "total_cost_usd": 0.0,
            },
        )
        m_entry["calls"] += 1
        if t.get("status") != "success":
            m_entry["error_calls"] += 1
        m_entry["total_tokens"] += int(t.get("total_tokens") or 0)
        m_entry["total_latency_ms"] += int(t.get("latency_ms") or 0)
        m_entry["total_cost_usd"] += float(t.get("estimated_cost_usd") or 0.0)

    by_node = []
    for entry in sorted(node_map.values(), key=lambda x: x["total_tokens"], reverse=True):
        by_node.append(
            {
                "node_name": entry["node_name"],
                "calls": entry["calls"],
                "error_calls": entry["error_calls"],
                "prompt_tokens": entry["prompt_tokens"],
                "completion_tokens": entry["completion_tokens"],
                "total_tokens": entry["total_tokens"],
                "avg_latency_ms": round(entry["total_latency_ms"] / entry["calls"], 1),
                "total_cost_usd": round(entry["total_cost_usd"], 6),
            }
        )

    by_model = []
    for entry in sorted(model_map.values(), key=lambda x: x["calls"], reverse=True):
        by_model.append(
            {
                "provider": entry["provider"],
                "model": entry["model"],
                "calls": entry["calls"],
                "error_calls": entry["error_calls"],
                "total_tokens": entry["total_tokens"],
                "avg_latency_ms": round(entry["total_latency_ms"] / entry["calls"], 1),
                "total_cost_usd": round(entry["total_cost_usd"], 6),
            }
        )

    recent_sorted = sorted(
        traces,
        key=lambda x: str(x.get("created_at") or ""),
        reverse=True,
    )[:25]

    return {
        "total_calls": total_calls,
        "success_calls": success_calls,
        "error_calls": error_calls,
        "success_rate": round((success_calls / total_calls) * 100.0, 2),
        "total_prompt_tokens": total_prompt,
        "total_completion_tokens": total_completion,
        "total_tokens": total_tokens,
        "total_cost_usd": round(total_cost, 6),
        "avg_latency_ms": avg_latency,
        "p95_latency_ms": p95_latency,
        "by_node": by_node,
        "by_model": by_model,
        "recent_traces": recent_sorted,
    }


async def get_llm_analytics_summary(days: int = 30) -> Dict[str, Any]:
    """Return aggregated LLM telemetry metrics over the requested time window."""
    safe_days = max(1, min(int(days or 30), 365))
    cutoff = datetime.now(timezone.utc) - timedelta(days=safe_days)
    traces: List[Dict[str, Any]] = []

    pool = await get_db_pool()
    if pool:
        query = """
        SELECT run_id, repo_name, node_name, provider, model, vuln_id,
               prompt_tokens, completion_tokens, total_tokens, usage_source,
               latency_ms, estimated_cost_usd, status, error_message, created_at
        FROM llm_traces
        WHERE created_at >= $1
        ORDER BY created_at DESC
        LIMIT 2000;
        """
        try:
            async with pool.acquire() as conn:
                rows = await conn.fetch(query, cutoff)
            traces = [_row_to_trace(r) for r in rows]
        except Exception as e:
            logger.warning(f"Failed to query llm_traces analytics: {e}")
            traces = list(RECENT_TRACES)
    else:
        for t in RECENT_TRACES:
            raw_ts = t.get("created_at")
            try:
                dt = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if dt >= cutoff:
                    traces.append(t)
            except Exception:
                traces.append(t)

    summary = aggregate_traces(traces)
    summary["window_days"] = safe_days
    return summary
