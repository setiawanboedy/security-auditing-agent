import pytest
from src.graph.step_logger import StepLogger


def test_step_logger_initialization():
    store = {}
    run_id = "test-run-123"
    store[run_id] = {"status": "QUEUED"}
    
    logger = StepLogger(run_id, store=store)
    steps = store[run_id].get("steps")
    assert steps is not None
    assert len(steps) == len(StepLogger.DEFAULT_STEPS)
    assert steps[0]["id"] == "clone_and_scan"
    assert steps[0]["status"] == "queued"
    assert steps[0]["duration"] == "0s"


def test_step_logger_workflow_progression():
    store = {}
    run_id = "test-run-456"
    store[run_id] = {"status": "RUNNING"}
    
    logger = StepLogger(run_id, store=store)
    
    # Start step 1
    logger.start_step("clone_and_scan", "Starting clone and scan...")
    step1 = store[run_id]["steps"][0]
    assert step1["status"] == "in_progress"
    assert len(step1["logs"]) == 1
    assert "Starting clone and scan..." in step1["logs"][0]
    assert "[INFO]" in step1["logs"][0]
    
    # Log intermediate messages
    logger.log("clone_and_scan", "Discovered CVE-2024-34351 in nextjs", level="WARN")
    assert len(step1["logs"]) == 2
    assert "[WARN]" in step1["logs"][1]
    
    # Complete step 1
    logger.complete_step("clone_and_scan", "Clone and scan finished successfully.")
    assert step1["status"] == "completed"
    assert len(step1["logs"]) == 3
    assert "[OK]" in step1["logs"][2]
    assert "s" in step1["duration"]

    # Fail step 2
    logger.start_step("reachability_triage", "Starting reachability analysis...")
    logger.fail_step("reachability_triage", "Syntax error in AST parsing")
    step2 = store[run_id]["steps"][1]
    assert step2["status"] == "failed"
    assert any("[ERROR]" in l for l in step2["logs"])

