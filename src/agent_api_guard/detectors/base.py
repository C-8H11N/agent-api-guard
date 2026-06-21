from __future__ import annotations

from typing import Protocol

from agent_api_guard.models import Finding, ScanContext
from agent_api_guard.normalize import NormalizedInput


class Detector(Protocol):
    name: str

    def scan(self, normalized: NormalizedInput, context: ScanContext) -> list[Finding]:
        ...
