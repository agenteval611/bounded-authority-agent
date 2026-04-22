from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Dict, List, Optional
import time
import uuid


@dataclass
class DelegationEvent:
    event_id: str
    timestamp: float
    from_agent: str
    to_agent: str
    action: str
    privilege: str
    context: Dict
    parent_event_id: Optional[str] = None


class DelegationTracker:
    def __init__(self) -> None:
        self.events: List[DelegationEvent] = []

    def record(
        self,
        from_agent: str,
        to_agent: str,
        action: str,
        privilege: str,
        context: Dict,
        parent_event_id: Optional[str] = None,
    ) -> DelegationEvent:
        event = DelegationEvent(
            event_id=str(uuid.uuid4()),
            timestamp=time.time(),
            from_agent=from_agent,
            to_agent=to_agent,
            action=action,
            privilege=privilege,
            context=context,
            parent_event_id=parent_event_id,
        )
        self.events.append(event)
        return event

    def get_event_by_id(self, event_id: str) -> Optional[DelegationEvent]:
        for event in self.events:
            if event.event_id == event_id:
                return event
        return None

    def get_path(self, event: DelegationEvent) -> List[DelegationEvent]:
        path = [event]
        current_parent = event.parent_event_id

        while current_parent:
            parent = self.get_event_by_id(current_parent)
            if parent is None:
                break
            path.append(parent)
            current_parent = parent.parent_event_id

        path.reverse()
        return path

    def render_path(self, path: List[DelegationEvent]) -> str:
        if not path:
            return ""
        nodes = [path[0].from_agent]
        for event in path:
            nodes.append(event.to_agent)
        return " -> ".join(nodes)

    def serialize_path(self, path: List[DelegationEvent]) -> List[Dict]:
        return [asdict(event) for event in path]
