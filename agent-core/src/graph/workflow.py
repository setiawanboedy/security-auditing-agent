import logging
from typing import Literal
from langgraph.graph import StateGraph, START, END

from ..schemas.state import SecurityAgentState
from .nodes import SecurityAgentNodes

logger = logging.getLogger(__name__)


def should_continue_after_scan(state: SecurityAgentState) -> Literal["reachability_triage", "__end__"]:
    if not state.detected_vulns:
        return END
    return "reachability_triage"


def should_continue_after_triage(state: SecurityAgentState) -> Literal["patch_generation", "__end__"]:
    if not state.active_vuln:
        return END
    return "patch_generation"


def route_sandbox_result(state: SecurityAgentState) -> Literal["human_approval", "reflection_and_retry", "__end__"]:
    if state.is_verified:
        return "human_approval"
    if state.retry_count < state.max_retries:
        return "reflection_and_retry"
    return END


def route_approval(state: SecurityAgentState) -> Literal["pr_delivery", "__end__"]:
    if state.human_approved:
        return "pr_delivery"
    return END


def create_security_agent_graph(nodes: SecurityAgentNodes):
    """Builds and compiles the 7-node LangGraph State Machine."""
    workflow = StateGraph(SecurityAgentState)

    # Register Nodes
    workflow.add_node("clone_and_scan", nodes.clone_and_scan_node)
    workflow.add_node("reachability_triage", nodes.reachability_triage_node)
    workflow.add_node("patch_generation", nodes.patch_generation_node)
    workflow.add_node("sandbox_verification", nodes.sandbox_verification_node)
    workflow.add_node("reflection_and_retry", nodes.reflection_and_retry_node)
    workflow.add_node("human_approval", nodes.human_approval_gate)
    workflow.add_node("pr_delivery", nodes.pr_delivery_node)

    # Register Edges & Conditional Routing
    workflow.add_edge(START, "clone_and_scan")

    workflow.add_conditional_edges(
        "clone_and_scan",
        should_continue_after_scan,
        {
            "reachability_triage": "reachability_triage",
            END: END
        }
    )

    workflow.add_conditional_edges(
        "reachability_triage",
        should_continue_after_triage,
        {
            "patch_generation": "patch_generation",
            END: END
        }
    )

    workflow.add_edge("patch_generation", "sandbox_verification")

    workflow.add_conditional_edges(
        "sandbox_verification",
        route_sandbox_result,
        {
            "human_approval": "human_approval",
            "reflection_and_retry": "reflection_and_retry",
            END: END
        }
    )

    workflow.add_edge("reflection_and_retry", "patch_generation")

    workflow.add_conditional_edges(
        "human_approval",
        route_approval,
        {
            "pr_delivery": "pr_delivery",
            END: END
        }
    )

    workflow.add_edge("pr_delivery", END)

    return workflow.compile()

