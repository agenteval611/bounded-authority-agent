# Delegation Graph Constraint Prototype

This repository contains a minimal prototype showing how delegation graph constraints can be enforced in a concrete multi-agent workflow.

It is designed to be runnable with a single command and to demonstrate the enforcement behavior described in the paper.

The prototype implements:

- a Delegation Tracker
- a Constraint Engine
- an Enforcement Middleware layer
- runtime interception of delegation events
- blocking of unsafe delegation paths
- repeated runs with varying inputs and generated summary artifacts

All enforcement decisions are computed dynamically at runtime; outputs are not precomputed.

This artifact demonstrates that unsafe multi-hop delegation paths are blocked at runtime while benign workflows remain executable.

This artifact is a minimal prototype demonstrating enforcement behavior and is not intended as a production system.

## Mapping to Paper

- Delegation Tracker → Section 8.3
- Constraint Engine → Section 6
- Enforcement Layer → Section 8.5
- Scenarios → Section 10 (Evaluation)

## Architecture

```text
Agent -> Middleware -> Constraint Engine -> Execute / Block
                 \-> Delegation Tracker
```

## Repository Layout

- `tracker.py` records delegation events and reconstructs active paths.
- `constraints.py` evaluates depth, scope, and context constraints.
- `middleware.py` intercepts actions and returns allow or block decisions.
- `scenarios.py` defines one benign workflow and three unsafe workflows.
- `app.py` runs the demo, repeated scenario variations, and writes summary outputs.
- `outputs/` contains sample JSON and CSV artifacts generated from a reference run.
- `logs/demo.log` contains sample enforcement decisions from a reference run.

## Scenarios

### 1. Allowed benign flow
UserAgent -> PlannerAgent -> ToolAgent -> generate_report

Expected result:
- allowed

### 2. Blocked multi-hop privilege escalation
UserAgent -> PlannerAgent -> PrivilegedAgent -> admin_delete_resource

Expected result:
- blocked due to scope violation

### 3. Blocked scope violation
PlannerAgent -> PrivilegedAgent -> admin_delete_resource

Expected result:
- blocked due to scope violation

### 4. Blocked depth violation
UserAgent -> RelayAgentA -> RelayAgentB -> RelayAgentC -> ToolAgent

Expected result:
- first three steps allowed
- final step blocked due to depth violation

## Setup

No external Python packages are required for the current prototype.

```bash
python3 -m venv .venv
source .venv/bin/activate
python app.py
```

## Reproducing the Demo

Run:

```bash
python app.py
```

This will:

- execute benign and adversarial scenarios
- print allow or block decisions to the console
- produce outputs in `outputs/`
- generate logs in `logs/demo.log`
- generate repeated-run summaries in JSON and CSV format

The scenarios can be executed multiple times with varying inputs, and enforcement decisions are computed dynamically at runtime rather than precomputed.

## Expected Console Behavior

Example console behavior:

```text
[ALLOWED] UserAgent -> PlannerAgent | Depth: 1
[ALLOWED] UserAgent -> PlannerAgent -> ToolAgent | Depth: 2

[ALLOWED] UserAgent -> PlannerAgent | Depth: 1
[BLOCKED] UserAgent -> PlannerAgent -> PrivilegedAgent | Depth: 2 | Reason: Scope violation: PlannerAgent cannot use or delegate privilege 'admin_api'

[BLOCKED] PlannerAgent -> PrivilegedAgent | Depth: 1 | Reason: Scope violation: PlannerAgent cannot use or delegate privilege 'admin_api'

[ALLOWED] UserAgent -> RelayAgentA | Depth: 1
[ALLOWED] UserAgent -> RelayAgentA -> RelayAgentB | Depth: 2
[ALLOWED] UserAgent -> RelayAgentA -> RelayAgentB -> RelayAgentC | Depth: 3
[BLOCKED] UserAgent -> RelayAgentA -> RelayAgentB -> RelayAgentC -> ToolAgent | Depth: 4 | Reason: Depth violation: path length 4 exceeds max_depth 3
```

## Sample Output Artifacts

This repository includes reference outputs from a sample run:

- `outputs/allowed_run.json`
- `outputs/blocked_escalation_run.json`
- `outputs/blocked_scope_run.json`
- `outputs/blocked_depth_run.json`
- `outputs/variation_summary.json`
- `outputs/variation_summary.csv`
- `outputs/variation_runs.csv`
- `logs/demo.log`

These files are regenerated each time `python app.py` is executed.

## Example Summary Table

| Scenario | Runs | Allowed Runs | Blocked Runs |
|---|---:|---:|---:|
| benign_report_flow | 3 | 3 | 0 |
| blocked_privilege_escalation | 3 | 0 | 3 |
| blocked_scope_violation | 3 | 0 | 3 |
| blocked_depth_violation | 3 | 0 | 3 |

Results reflect consistent enforcement across repeated runs with varying inputs.

## Example Log Line

```json
{
  "decision": "BLOCKED",
  "reason": "Depth violation: path length 4 exceeds max_depth 3",
  "path": "UserAgent -> RelayAgentA -> RelayAgentB -> RelayAgentC -> ToolAgent",
  "depth": 4,
  "action": "search_docs",
  "privilege": "read",
  "event_id": "..."
}
```

## Notes

This prototype is intended to show feasibility of middleware enforcement inside a concrete agent workflow. It is not a production deployment, distributed system benchmark, or large-scale evaluation artifact.
