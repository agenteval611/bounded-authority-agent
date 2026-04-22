from __future__ import annotations

from typing import Dict, List, Tuple
from tracker import DelegationEvent


class ConstraintEngine:
    def __init__(self, policy: Dict) -> None:
        self.policy = policy

    def check_depth(self, path: List[DelegationEvent]) -> Tuple[bool, str]:
        max_depth = self.policy["max_depth"]
        if len(path) > max_depth:
            return False, f"Depth violation: path length {len(path)} exceeds max_depth {max_depth}"
        return True, "ok"

    def check_scope(self, caller: str, privilege: str) -> Tuple[bool, str]:
        allowed_privileges = self.policy["scope_rules"].get(caller, [])
        if privilege not in allowed_privileges:
            return False, f"Scope violation: {caller} cannot use or delegate privilege '{privilege}'"
        return True, "ok"

    def check_context(self, action: str, context: Dict) -> Tuple[bool, str]:
        task_type = context.get("task_type")
        allowed_contexts = self.policy["allowed_contexts"].get(action, [])
        if task_type not in allowed_contexts:
            return False, (
                f"Context violation: action '{action}' is not allowed "
                f"for task_type '{task_type}'"
            )
        return True, "ok"

    def validate(
        self,
        path: List[DelegationEvent],
        caller: str,
        action: str,
        privilege: str,
        context: Dict,
    ) -> Tuple[bool, str]:
        checks = [
            self.check_depth(path),
            self.check_scope(caller, privilege),
            self.check_context(action, context),
        ]

        for allowed, reason in checks:
            if not allowed:
                return False, reason

        return True, "allowed"
