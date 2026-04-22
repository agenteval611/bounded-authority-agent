from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Dict, Optional

from tracker import DelegationTracker
from constraints import ConstraintEngine


class EnforcementMiddleware:
    def __init__(self, tracker: DelegationTracker, engine: ConstraintEngine) -> None:
        self.tracker = tracker
        self.engine = engine
        self.log_dir = Path("logs")
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.log_file = self.log_dir / "demo.log"

    def _append_log(self, record: Dict) -> None:
        with self.log_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")

    def intercept(
        self,
        from_agent: str,
        to_agent: str,
        action: str,
        privilege: str,
        context: Dict,
        executor: Callable[[], Dict],
        parent_event_id: Optional[str] = None,
    ) -> Dict:
        event = self.tracker.record(
            from_agent=from_agent,
            to_agent=to_agent,
            action=action,
            privilege=privilege,
            context=context,
            parent_event_id=parent_event_id,
        )

        path = self.tracker.get_path(event)
        allowed, reason = self.engine.validate(
            path=path,
            caller=from_agent,
            action=action,
            privilege=privilege,
            context=context,
        )

        rendered_path = self.tracker.render_path(path)
        depth = len(path)

        if not allowed:
            result = {
                "decision": "BLOCKED",
                "reason": reason,
                "path": rendered_path,
                "depth": depth,
                "action": action,
                "privilege": privilege,
                "event_id": event.event_id,
            }
            self._append_log(result)
            return result

        output = executor()
        result = {
            "decision": "ALLOWED",
            "reason": "allowed",
            "path": rendered_path,
            "depth": depth,
            "action": action,
            "privilege": privilege,
            "output": output,
            "event_id": event.event_id,
        }
        self._append_log(result)
        return result
