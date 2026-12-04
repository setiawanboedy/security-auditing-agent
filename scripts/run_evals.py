#!/usr/bin/env python3
"""CLI runner for the Autonomous Security Auditing Agent AI Evaluation Harness.

Usage:
    python scripts/run_evals.py --mode offline_deterministic
    python scripts/run_evals.py --mode live
"""
import argparse
import asyncio
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENT_CORE_DIR = REPO_ROOT / "agent-core"
if str(AGENT_CORE_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_CORE_DIR))

from src.evals.runner import run_full_evaluation  # noqa: E402


async def _main() -> None:
    parser = argparse.ArgumentParser(description="Run AI Evaluation & Benchmark Suite")
    parser.add_argument(
        "--mode",
        choices=["offline_deterministic", "live"],
        default="offline_deterministic",
        help="Evaluation mode (offline_deterministic for CI/reproducibility, live for real LLM calls)",
    )
    parser.add_argument("--dataset", default=str(REPO_ROOT / "evals" / "dataset.json"))
    parser.add_argument("--output-json", default=str(REPO_ROOT / "evals" / "latest_report.json"))
    parser.add_argument("--output-md", default=str(REPO_ROOT / "docs" / "EVAL_REPORT.md"))
    args = parser.parse_args()

    llm_client = None
    if args.mode == "live":
        from src.llm.client import create_llm_client

        llm_client = create_llm_client()

    report = await run_full_evaluation(
        dataset_path=args.dataset,
        output_json_path=args.output_json,
        output_md_path=args.output_md,
        mode=args.mode,
        llm_client=llm_client,
    )

    reach = report["reachability"]
    rem = report["remediation"]
    print(f"[EVAL COMPLETE] mode={report['mode']} dataset={report['dataset_version']}")
    print(
        f"  Reachability : Precision={reach['precision_pct']}% Recall={reach['recall_pct']}% "
        f"F1={reach['f1_pct']}% TokenSavings={reach['token_savings_pct']}%"
    )
    print(
        f"  Remediation  : Pass@1={rem['pass_at_1_pct']}% Pass@3={rem['pass_at_3_pct']}% "
        f"(+{rem['reflection_lift_pct']}% lift) SAST PoC Fix Rate={rem['sast_poc_fix_rate_pct']}%"
    )
    print(f"  Reports saved: {args.output_json} & {args.output_md}")


if __name__ == "__main__":
    asyncio.run(_main())
