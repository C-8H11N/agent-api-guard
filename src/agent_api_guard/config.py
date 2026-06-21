from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

from agent_api_guard.models import GuardConfig


def load_config(path: str | None = None) -> GuardConfig:
    candidates = []
    if path:
        candidates.append(Path(path))
    if os.environ.get("AGENT_GUARD_CONFIG"):
        candidates.append(Path(os.environ["AGENT_GUARD_CONFIG"]))
    candidates.append(Path("agent-guard.yml"))

    for candidate in candidates:
        if candidate.exists():
            data = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
            return GuardConfig(**_flatten_config(data))
    return GuardConfig()


def _flatten_config(data: dict[str, Any]) -> dict[str, Any]:
    flattened = dict(data)
    url_policy = flattened.pop("url_policy", {}) or {}
    detectors = flattened.pop("detectors", None)
    if url_policy:
        flattened["allow_private_ips"] = url_policy.get("allow_private_ips", url_policy.get("allow_private", False))
        flattened["allow_localhost_urls"] = url_policy.get("allow_localhost", False)
        flattened["allowed_domains"] = url_policy.get("allowed_domains", [])
        flattened["blocked_domains"] = url_policy.get("blocked_domains", [])
    if isinstance(detectors, dict):
        flattened["enabled_detectors"] = [name for name, enabled in detectors.items() if enabled]
    return flattened
