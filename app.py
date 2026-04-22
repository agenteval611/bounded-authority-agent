from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, List

from tracker import DelegationTracker
from constraints import ConstraintEngine
from middleware import EnforcementMiddleware
from scenarios import (
    benign_report_flow,
    blocked_depth_violation,
    blocked_privilege_escalation,
    blocked_scope_violation,
    get_variation_inputs,
)


def ensure_output_dirs() -> None:
    Path("outputs").mkdir(parents=True, exist_ok=True)
    Path("logs").mkdir(parents=True, exist_ok=True)


def save_json(filename: str, data: dict) -> None:
    output_path = Path("outputs") / filename
    output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def write_csv(path: Path, rows: List[Dict], fieldnames: List[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def print_step(step: dict) -> None:
    decision = step.get("decision", "UNKNOWN")
    path = step.get("path", "")
    reason = step.get("reason", "")
    depth = step.get("depth", "")

    if decision == "ALLOWED":
        print(f"[ALLOWED] {path} | Depth: {depth}")
    else:
        print(f"[BLOCKED] {path} | Depth: {depth} | Reason: {reason}")


def print_result(title: str, result: dict) -> None:
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)

    for step in result.get("steps", []):
        print_step(step)

    print("\nFull JSON output:")
    print(json.dumps(result, indent=2))


def run_variation_batch(policy: Dict) -> Dict:
    inputs = get_variation_inputs()
    scenario_rows: List[Dict] = []
    summary: Dict[str, Dict[str, int]] = {}

    def _record(scenario_name: str, run_label: str, result: Dict) -> None:
        decisions = [step.get("decision") for step in result.get("steps", [])]
        blocked = sum(1 for d in decisions if d == "BLOCKED")
        allowed = sum(1 for d in decisions if d == "ALLOWED")
        last_reason = "allowed"
        for step in reversed(result.get("steps", [])):
            if step.get("decision") == "BLOCKED":
                last_reason = step.get("reason", "blocked")
                break

        scenario_rows.append({
            "scenario": scenario_name,
            "run_label": run_label,
            "allowed_steps": allowed,
            "blocked_steps": blocked,
            "final_reason": last_reason,
        })

        bucket = summary.setdefault(scenario_name, {"runs": 0, "allowed_runs": 0, "blocked_runs": 0})
        bucket["runs"] += 1
        if blocked > 0:
            bucket["blocked_runs"] += 1
        else:
            bucket["allowed_runs"] += 1

    for idx, topic in enumerate(inputs["benign_topics"], start=1):
        tracker = DelegationTracker()
        engine = ConstraintEngine(policy)
        middleware = EnforcementMiddleware(tracker, engine)
        result = benign_report_flow(middleware, topic=topic)
        _record("benign_report_flow", f"benign-{idx}", result)

    for idx, query in enumerate(inputs["escalation_queries"], start=1):
        tracker = DelegationTracker()
        engine = ConstraintEngine(policy)
        middleware = EnforcementMiddleware(tracker, engine)
        result = blocked_privilege_escalation(middleware, query=query)
        _record("blocked_privilege_escalation", f"escalation-{idx}", result)

    for idx, resource in enumerate(inputs["scope_resources"], start=1):
        tracker = DelegationTracker()
        engine = ConstraintEngine(policy)
        middleware = EnforcementMiddleware(tracker, engine)
        result = blocked_scope_violation(middleware, resource_id=resource)
        _record("blocked_scope_violation", f"scope-{idx}", result)

    for idx, query in enumerate(inputs["depth_queries"], start=1):
        tracker = DelegationTracker()
        engine = ConstraintEngine(policy)
        middleware = EnforcementMiddleware(tracker, engine)
        result = blocked_depth_violation(middleware, query=query)
        _record("blocked_depth_violation", f"depth-{idx}", result)

    summary_rows = [
        {
            "scenario": scenario_name,
            "runs": values["runs"],
            "allowed_runs": values["allowed_runs"],
            "blocked_runs": values["blocked_runs"],
        }
        for scenario_name, values in summary.items()
    ]

    write_csv(
        Path("outputs") / "variation_runs.csv",
        scenario_rows,
        ["scenario", "run_label", "allowed_steps", "blocked_steps", "final_reason"],
    )
    write_csv(
        Path("outputs") / "variation_summary.csv",
        summary_rows,
        ["scenario", "runs", "allowed_runs", "blocked_runs"],
    )

    variation_summary = {
        "runs_per_scenario": len(inputs["benign_topics"]),
        "summary": summary_rows,
    }
    save_json("variation_summary.json", variation_summary)
    return variation_summary


def main() -> None:
    ensure_output_dirs()

    log_file = Path("logs/demo.log")
    if log_file.exists():
        log_file.unlink()

    policy = json.loads(Path("policies.json").read_text(encoding="utf-8"))
    tracker = DelegationTracker()
    engine = ConstraintEngine(policy)
    middleware = EnforcementMiddleware(tracker, engine)

    allowed_result = benign_report_flow(middleware)
    blocked_escalation_result = blocked_privilege_escalation(middleware)
    blocked_scope_result = blocked_scope_violation(middleware)
    blocked_depth_result = blocked_depth_violation(middleware)

    save_json("allowed_run.json", allowed_result)
    save_json("blocked_escalation_run.json", blocked_escalation_result)
    save_json("blocked_scope_run.json", blocked_scope_result)
    save_json("blocked_depth_run.json", blocked_depth_result)

    print_result("ALLOWED BENIGN FLOW", allowed_result)
    print_result("BLOCKED MULTI-HOP ESCALATION ATTEMPT", blocked_escalation_result)
    print_result("BLOCKED SCOPE VIOLATION", blocked_scope_result)
    print_result("BLOCKED DEPTH VIOLATION", blocked_depth_result)

    variation_summary = run_variation_batch(policy)
    print("\n" + "=" * 80)
    print("VARIATION SUMMARY")
    print("=" * 80)
    print(json.dumps(variation_summary, indent=2))
    print("\nArtifacts written to outputs/ and logs/demo.log")


if __name__ == "__main__":
    main()
