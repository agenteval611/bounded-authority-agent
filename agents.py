from __future__ import annotations

from dataclasses import dataclass
from typing import List


@dataclass
class Agent:
    name: str
    privileges: List[str]
