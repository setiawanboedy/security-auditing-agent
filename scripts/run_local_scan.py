#!/usr/bin/env python3
"""
Autonomous Security Auditing Bot - Local CLI Scanner
Allows running the security audit pipeline directly against a local directory or repository.
Usage:
    python scripts/run_local_scan.py --target ./sample-vulnerable-nextjs --auto-approve
"""

import os
import sys
import argparse
import asyncio
from pathlib import Path

# Add project root and agent-core to path
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "agent-core"))

from src.schemas.state import SecurityAgentState
from src.graph.nodes import SecurityAgentNodes
from src.graph.workflow import create_security_agent_graph
from src.llm.client import LiteLLMClient


async def main():
    parser = argparse.ArgumentParser(description="Run Autonomous Security Audit locally.")
    parser.add_argument("--target", required=True, help="Path to local target repository directory.")
    parser.add_argument("--repo-url", default="https://github.com/my-org/local-test.git", help="Repository URL.")
    parser.add_argument("--branch", default="main", help="Target branch name.")
    parser.add_argument("--auto-approve", action="store_true", help="Automatically approve remediations without prompting.")
    args = parser.parse_args()

    target_path = Path(args.target).resolve()
    if not target_path.exists():
        print(f"❌ Error: Target path does not exist: {target_path}")
        sys.exit(1)

    repo_name = target_path.name
    print("=" * 60)
    print(f"🛡️  Starting Autonomous Security Audit on: {repo_name}")
    print(f"📁 Target Directory: {target_path}")
    print("=" * 60)

    # Initialize nodes and workflow
    nodes = SecurityAgentNodes()
    graph = create_security_agent_graph(nodes)

    initial_state = SecurityAgentState(
        repo_url=args.repo_url,
        repo_name=repo_name,
        target_branch=args.branch,
        work_dir=str(target_path),
        human_approved=args.auto_approve
    )

    print("\n[Step 1 & 2] Executing Scans & Reachability Triage...")
    result = await graph.ainvoke(initial_state)
    final_state = SecurityAgentState(**result) if isinstance(result, dict) else result

    print(f"\n📊 Scan Findings:")
    print(f" - Total Actionable Reachable Vulns: {len(final_state.detected_vulns)}")
    for idx, v in enumerate(final_state.detected_vulns, 1):
        print(f"   {idx}. [{v.severity}] {v.vuln_id} ({v.source}) in {v.target_file}")
        if v.package_name:
            print(f"      Package: {v.package_name} ({v.installed_version} -> {v.fixed_version})")

    if not final_state.detected_vulns:
        print("\n✅ Clean! No high or critical reachable vulnerabilities found.")
        return

    if final_state.generated_diff:
        print("\n" + "=" * 60)
        print("🔍 Proposed Remediation Diff:")
        print("=" * 60)
        print(final_state.generated_diff)

    print("\n" + "=" * 60)
    print(f"🧪 Ephemeral Sandbox Test Verified: {final_state.is_verified}")
    print(f"👤 Human Approved: {final_state.human_approved}")
    if final_state.pr_url:
        print(f"🚀 Pull Request: {final_state.pr_url}")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(main())
