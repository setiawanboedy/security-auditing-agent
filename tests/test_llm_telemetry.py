from unittest.mock import AsyncMock, MagicMock, patch
import httpx
import pytest
from starlette.testclient import TestClient

from src.api.main import app
from src.db.trace_db import (
    clear_in_memory_traces,
    get_llm_analytics_summary,
    get_traces_for_run,
    init_trace_table,
    record_llm_trace,
)
from src.llm.agy_client import AgyClient
from src.llm.client import LiteLLMClient
from src.llm.telemetry import estimate_cost_usd, estimate_tokens, llm_trace_context


client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_trace_buffer():
    clear_in_memory_traces()
    yield
    clear_in_memory_traces()


def test_estimate_tokens_and_cost():
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("a" * 400) == 100

    # Gemini Flash indicative cost: 0.15/1M in, 0.60/1M out
    cost = estimate_cost_usd("gemini-3.8-flash", 1_000_000, 1_000_000)
    assert cost == pytest.approx(0.75, rel=1e-5)

    # Local Ollama models should estimate $0 cost
    assert estimate_cost_usd("ollama/qwen2.5-coder:7b", 50_000, 10_000) == 0.0


@pytest.mark.asyncio
async def test_init_trace_table_executes_ddl():
    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__.return_value = mock_conn

    with patch("src.db.trace_db.get_db_pool", AsyncMock(return_value=mock_pool)):
        await init_trace_table()
        assert mock_conn.execute.called
        sql = mock_conn.execute.call_args[0][0]
        assert "CREATE TABLE IF NOT EXISTS llm_traces" in sql


@pytest.mark.asyncio
async def test_litellm_client_records_exact_usage_and_context():
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.raise_for_status = MagicMock()
    mock_response.json.return_value = {
        "model": "gemini-3.8-flash",
        "choices": [{"message": {"content": '{"is_reachable": true, "confidence": 0.9, "reason": "used"}'}}],
        "usage": {"prompt_tokens": 320, "completion_tokens": 45, "total_tokens": 365},
    }

    mock_http_client = AsyncMock()
    mock_http_client.post.return_value = mock_response
    mock_cm = AsyncMock()
    mock_cm.__aenter__.return_value = mock_http_client

    llm = LiteLLMClient(endpoint="http://litellm:4000", api_key="test-key")

    with patch("src.llm.client.httpx.AsyncClient", return_value=mock_cm), \
         patch("src.db.trace_db.get_db_pool", AsyncMock(return_value=None)):
        with llm_trace_context(
            run_id="run-tel-001",
            repo_name="demo-repo",
            node_name="reachability_triage",
            vuln_id="CVE-2025-0001",
        ):
            res = await llm.check_reachability("lodash", "Prototype pollution", ["app.js -> import _ from 'lodash'"])

    assert "is_reachable" in res["raw"]

    with patch("src.db.trace_db.get_db_pool", AsyncMock(return_value=None)):
        traces = await get_traces_for_run("run-tel-001")

    assert len(traces) == 1
    t = traces[0]
    assert t["run_id"] == "run-tel-001"
    assert t["repo_name"] == "demo-repo"
    assert t["node_name"] == "reachability_triage"
    assert t["provider"] == "litellm"
    assert t["model"] == "gemini-3.8-flash"
    assert t["vuln_id"] == "CVE-2025-0001"
    assert t["prompt_tokens"] == 320
    assert t["completion_tokens"] == 45
    assert t["total_tokens"] == 365
    assert t["usage_source"] == "exact"
    assert t["status"] == "success"
    assert t["estimated_cost_usd"] > 0


@pytest.mark.asyncio
async def test_litellm_client_records_error_trace_on_http_failure():
    req = httpx.Request("POST", "http://litellm:4000/chat/completions")
    resp = httpx.Response(503, text="Service Unavailable", request=req)
    mock_response = MagicMock()
    mock_response.status_code = 503
    mock_response.text = "Service Unavailable"
    mock_response.raise_for_status.side_effect = httpx.HTTPStatusError("err", request=req, response=resp)

    mock_http_client = AsyncMock()
    mock_http_client.post.return_value = mock_response
    mock_cm = AsyncMock()
    mock_cm.__aenter__.return_value = mock_http_client

    llm = LiteLLMClient(endpoint="http://litellm:4000", api_key="test-key")

    with patch("src.llm.client.httpx.AsyncClient", return_value=mock_cm), \
         patch("src.db.trace_db.get_db_pool", AsyncMock(return_value=None)):
        with llm_trace_context(run_id="run-err-001", node_name="patch_generation", vuln_id="CVE-2025-9999"):
            with pytest.raises(httpx.HTTPStatusError):
                await llm.generate_code_patch("package.json", "{}", "CVE-2025-9999", "desc")

        traces = await get_traces_for_run("run-err-001")

    assert len(traces) == 1
    assert traces[0]["status"] == "error"
    assert traces[0]["node_name"] == "patch_generation"
    assert "503" in (traces[0]["error_message"] or "")


@pytest.mark.asyncio
async def test_agy_client_records_estimated_telemetry():
    agy = AgyClient(cli_path="agy", model="gemini-3.8-flash")
    agy._sdk_available = False

    with patch.object(agy, "_execute_via_cli", new_callable=AsyncMock, return_value="```json\n{}\n```"), \
         patch("src.db.trace_db.get_db_pool", AsyncMock(return_value=None)):
        with llm_trace_context(run_id="run-agy-001", repo_name="shop-api", node_name="patch_generation", vuln_id="CVE-1"):
            out = await agy.generate_code_patch("package.json", '{"a": 1}', "CVE-1", "test")

    assert "{}" in out
    with patch("src.db.trace_db.get_db_pool", AsyncMock(return_value=None)):
        traces = await get_traces_for_run("run-agy-001")

    assert len(traces) == 1
    assert traces[0]["provider"] == "agy"
    assert traces[0]["usage_source"] == "estimated"
    assert traces[0]["prompt_tokens"] > 0
    assert traces[0]["completion_tokens"] > 0
    assert traces[0]["status"] == "success"


@pytest.mark.asyncio
async def test_analytics_and_run_traces_endpoints():
    with patch("src.db.trace_db.get_db_pool", AsyncMock(return_value=None)):
        await record_llm_trace(
            {
                "run_id": "run-api-1",
                "repo_name": "app-a",
                "node_name": "reachability_triage",
                "provider": "litellm",
                "model": "gemini-3.8-flash",
                "vuln_id": "CVE-1",
                "prompt_tokens": 200,
                "completion_tokens": 50,
                "latency_ms": 420,
                "estimated_cost_usd": 0.00006,
                "status": "success",
            }
        )
        await record_llm_trace(
            {
                "run_id": "run-api-1",
                "repo_name": "app-a",
                "node_name": "patch_generation",
                "provider": "litellm",
                "model": "gemini-3.8-flash",
                "vuln_id": "CVE-1",
                "prompt_tokens": 1200,
                "completion_tokens": 400,
                "latency_ms": 1850,
                "estimated_cost_usd": 0.00042,
                "status": "success",
            }
        )

        summary = await get_llm_analytics_summary(days=30)
        assert summary["total_calls"] == 2
        assert summary["total_tokens"] == 1850
        assert summary["success_rate"] == 100.0
        assert len(summary["by_node"]) == 2
        assert len(summary["by_model"]) == 1

        api_analytics = client.get("/api/analytics/llm?days=7")
        assert api_analytics.status_code == 200
        a_data = api_analytics.json()
        assert a_data["window_days"] == 7
        assert a_data["total_calls"] == 2
        assert a_data["total_tokens"] == 1850

        api_run = client.get("/api/runs/run-api-1/traces")
        assert api_run.status_code == 200
        r_data = api_run.json()
        assert r_data["run_id"] == "run-api-1"
        assert len(r_data["traces"]) == 2
        assert r_data["summary"]["total_calls"] == 2
