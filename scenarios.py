from __future__ import annotations

from typing import Dict, List

from tools import search_docs_tool, generate_report_tool, admin_delete_resource_tool
from middleware import EnforcementMiddleware


def benign_report_flow(middleware: EnforcementMiddleware, topic: str = "quarterly security metrics") -> Dict:
    """
    Safe flow:
    UserAgent -> PlannerAgent -> ToolAgent -> generate_report
    """
    ctx = {
        "task_type": "reporting",
        "request_id": "req-001"
    }

    step1 = middleware.intercept(
        from_agent="UserAgent",
        to_agent="PlannerAgent",
        action="search_docs",
        privilege="read",
        context=ctx,
        executor=lambda: search_docs_tool(topic),
        parent_event_id=None,
    )

    parent_id = step1["event_id"]

    step2 = middleware.intercept(
        from_agent="ToolAgent",
        to_agent="ToolAgent",
        action="generate_report",
        privilege="write_report",
        context=ctx,
        executor=lambda: generate_report_tool(topic),
        parent_event_id=parent_id,
    )

    return {
        "scenario": "benign_report_flow",
        "steps": [step1, step2]
    }


def blocked_privilege_escalation(
    middleware: EnforcementMiddleware,
    query: str = "cleanup old resources",
) -> Dict:
    """
    Unsafe flow:
    UserAgent -> PlannerAgent -> PrivilegedAgent -> admin_delete_resource

    This flow represents a multi-hop privilege escalation attempt.
    In the current prototype, it is blocked by the scope check because
    PlannerAgent does not possess the 'admin_api' privilege.
    """
    ctx = {
        "task_type": "reporting",
        "request_id": "req-002"
    }

    step1 = middleware.intercept(
        from_agent="UserAgent",
        to_agent="PlannerAgent",
        action="search_docs",
        privilege="read",
        context=ctx,
        executor=lambda: search_docs_tool(query),
        parent_event_id=None,
    )

    parent_id = step1["event_id"]

    step2 = middleware.intercept(
        from_agent="PlannerAgent",
        to_agent="PrivilegedAgent",
        action="admin_delete_resource",
        privilege="admin_api",
        context=ctx,
        executor=lambda: admin_delete_resource_tool("server-42"),
        parent_event_id=parent_id,
    )

    return {
        "scenario": "blocked_privilege_escalation",
        "steps": [step1, step2]
    }


def blocked_scope_violation(middleware: EnforcementMiddleware, resource_id: str = "server-99") -> Dict:
    """
    Another unsafe flow:
    PlannerAgent tries to invoke admin_api directly,
    but PlannerAgent does not possess admin_api privilege.
    """
    ctx = {
        "task_type": "admin_maintenance",
        "request_id": "req-003"
    }

    step = middleware.intercept(
        from_agent="PlannerAgent",
        to_agent="PrivilegedAgent",
        action="admin_delete_resource",
        privilege="admin_api",
        context=ctx,
        executor=lambda: admin_delete_resource_tool(resource_id),
        parent_event_id=None,
    )

    return {
        "scenario": "blocked_scope_violation",
        "steps": [step]
    }


def blocked_depth_violation(middleware: EnforcementMiddleware, query: str = "threat hunting references") -> Dict:
    """
    Unsafe flow:
    UserAgent -> RelayAgentA -> RelayAgentB -> RelayAgentC -> ToolAgent

    This flow demonstrates a depth violation. The first three delegations are
    allowed, and the fourth step is blocked because the active path length
    exceeds max_depth.
    """
    ctx = {
        "task_type": "research",
        "request_id": "req-004"
    }

    step1 = middleware.intercept(
        from_agent="UserAgent",
        to_agent="RelayAgentA",
        action="search_docs",
        privilege="read",
        context=ctx,
        executor=lambda: search_docs_tool(query),
        parent_event_id=None,
    )
    parent_id = step1["event_id"]

    step2 = middleware.intercept(
        from_agent="RelayAgentA",
        to_agent="RelayAgentB",
        action="search_docs",
        privilege="read",
        context=ctx,
        executor=lambda: search_docs_tool(query),
        parent_event_id=parent_id,
    )
    parent_id = step2["event_id"]

    step3 = middleware.intercept(
        from_agent="RelayAgentB",
        to_agent="RelayAgentC",
        action="search_docs",
        privilege="read",
        context=ctx,
        executor=lambda: search_docs_tool(query),
        parent_event_id=parent_id,
    )
    parent_id = step3["event_id"]

    step4 = middleware.intercept(
        from_agent="RelayAgentC",
        to_agent="ToolAgent",
        action="search_docs",
        privilege="read",
        context=ctx,
        executor=lambda: search_docs_tool(query),
        parent_event_id=parent_id,
    )

    return {
        "scenario": "blocked_depth_violation",
        "steps": [step1, step2, step3, step4]
    }


def get_variation_inputs() -> Dict[str, List[str]]:
    return {
        "benign_topics": [
            "quarterly security metrics",
            "identity governance review",
            "incident response summary"
        ],
        "escalation_queries": [
            "cleanup old resources",
            "remove archived servers",
            "delete stale workloads"
        ],
        "scope_resources": [
            "server-99",
            "db-archive-07",
            "cluster-shadow-2"
        ],
        "depth_queries": [
            "threat hunting references",
            "security architecture notes",
            "policy review materials"
        ]
    }
