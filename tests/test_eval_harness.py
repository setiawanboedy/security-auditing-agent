import json
import pytest
from starlette.testclient import TestClient

from src.api.main import app
from src.evals.runner import (
    evaluate_reachability_suite,
    evaluate_remediation_suite,
    load_dataset,
    run_full_evaluation,
)


client = TestClient(app)


def test_dataset_has_multi_language_ground_truth_cases():
    ds = load_dataset()
    assert len(ds["reachability_cases"]) >= 10
    assert len(ds["remediation_cases"]) >= 8
    ecosystems = {c["ecosystem"] for c in ds["reachability_cases"]}
    assert {"node", "python", "php"}.issubset(ecosystems)


@pytest.mark.asyncio
async def test_reachability_eval_suite_measures_precision_recall_and_token_savings():
    ds = load_dataset()
    summary = await evaluate_reachability_suite(ds["reachability_cases"], llm_client=None)

    assert summary["total_cases"] == 10
    assert summary["precision_pct"] == 100.0
    assert summary["recall_pct"] == 100.0
    assert summary["f1_pct"] == 100.0
    assert summary["suppressed_cases"] == 5
    assert summary["token_savings_pct"] == 50.0
    assert summary["estimated_tokens_saved"] > 0


@pytest.mark.asyncio
async def test_remediation_eval_suite_measures_reflection_lift_and_poc_fix_rate():
    ds = load_dataset()
    summary = await evaluate_remediation_suite(ds["remediation_cases"], mode="offline_deterministic")

    assert summary["total_cases"] == 8
    assert summary["pass_at_1_count"] == 6
    assert summary["pass_at_1_pct"] == 75.0
    assert summary["pass_at_3_count"] == 8
    assert summary["pass_at_3_pct"] == 100.0
    assert summary["reflection_lift_pct"] == 25.0
    assert summary["sast_poc_fix_rate_pct"] == 100.0


@pytest.mark.asyncio
async def test_run_full_evaluation_writes_json_and_markdown_reports(tmp_path):
    json_out = tmp_path / "eval_report.json"
    md_out = tmp_path / "EVAL_REPORT.md"

    report = await run_full_evaluation(
        output_json_path=str(json_out),
        output_md_path=str(md_out),
        mode="offline_deterministic",
    )

    assert json_out.exists()
    assert md_out.exists()
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["reachability"]["f1_pct"] == report["reachability"]["f1_pct"]
    md_text = md_out.read_text(encoding="utf-8")
    assert "AI Evaluation & Benchmark Report" in md_text
    assert "Reflection Lift" in md_text


def test_analytics_evals_and_overview_endpoints():
    eval_res = client.get("/api/analytics/evals")
    assert eval_res.status_code == 200
    eval_data = eval_res.json()
    assert eval_data["available"] is True
    assert eval_data["reachability"]["f1_pct"] == 100.0
    assert eval_data["remediation"]["pass_at_3_pct"] == 100.0

    overview_res = client.get("/api/analytics/overview?days=30")
    assert overview_res.status_code == 200
    ov = overview_res.json()
    assert "llm" in ov and "evals" in ov and "pipeline" in ov
    assert ov["evals"]["available"] is True
