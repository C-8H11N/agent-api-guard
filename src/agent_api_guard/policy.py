from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import re
import secrets
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
DANGEROUS_ACTION = re.compile(r"(?:delete|remove|drop|execute|shell|terminal|payment|transfer|send[_ -]?mail|upload|publish|删除|执行|支付|转账|发邮件)", re.IGNORECASE)
_CONFIRMATION_SECRET = secrets.token_bytes(32)


class ActionRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    method: Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    target: str | None = Field(default=None, max_length=2048)
    user_confirmed: bool = False
    confirmation_token: str | None = Field(default=None, max_length=128)


class PolicyDecision(BaseModel):
    allowed: bool
    requires_confirmation: bool
    risk_level: Literal["low", "medium", "high", "critical"]
    reasons: list[str]
    policy: str = "default-deny-side-effects-v1"
    confirmation_token: str | None = None


class PolicyRule(BaseModel):
    name: str
    tool: str = "*"
    action: Literal["allow", "confirm", "deny"]
    methods: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)


class ActionPolicy(BaseModel):
    rules: list[PolicyRule] = Field(default_factory=list)


def load_action_policy(path: str | Path | None = None) -> ActionPolicy:
    candidate = Path(path) if path else Path("agent-policy.yml")
    if not candidate.exists():
        return ActionPolicy()
    raw = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
    return ActionPolicy.model_validate(raw)


def evaluate_action(action: ActionRequest, policy: ActionPolicy | None = None) -> PolicyDecision:
    matched = _match_rule(action, policy or load_action_policy())
    if matched and matched.action == "deny":
        return PolicyDecision(allowed=False, requires_confirmation=False, risk_level="critical", reasons=[f"Denied by policy rule: {matched.name}."], policy=matched.name)
    if matched and matched.action == "allow":
        return PolicyDecision(allowed=True, requires_confirmation=False, risk_level="low", reasons=[f"Allowed by policy rule: {matched.name}."], policy=matched.name)
    reasons: list[str] = []
    dangerous_name = bool(DANGEROUS_ACTION.search(action.name))
    mutating = action.method in MUTATING_METHODS
    if action.method == "DELETE" or dangerous_name:
        risk = "critical"
        reasons.append("The action name or HTTP method indicates a destructive or high-impact side effect.")
    elif action.method in {"PUT", "PATCH"}:
        risk = "high"
        reasons.append("The request can modify an existing resource.")
    elif action.method == "POST":
        risk = "medium"
        reasons.append("POST can create data or trigger an external side effect.")
    else:
        risk = "low"
        reasons.append("The request uses a read-only HTTP method.")
    requires_confirmation = mutating or dangerous_name or bool(matched and matched.action == "confirm")
    token = _confirmation_token(action) if requires_confirmation else None
    confirmation_valid = bool(action.user_confirmed and action.confirmation_token and hmac.compare_digest(action.confirmation_token, token or ""))
    if requires_confirmation and not confirmation_valid:
        reasons.append("Explicit human confirmation is required before execution.")
    if confirmation_valid:
        reasons.append("Human confirmation matches this exact action fingerprint.")
    return PolicyDecision(allowed=not requires_confirmation or confirmation_valid, requires_confirmation=requires_confirmation, risk_level=risk, reasons=reasons, policy=matched.name if matched else "default-deny-side-effects-v1", confirmation_token=None if confirmation_valid else token)


def _match_rule(action: ActionRequest, policy: ActionPolicy) -> PolicyRule | None:
    host = (urlparse(action.target).hostname or "").lower() if action.target else ""
    for rule in policy.rules:
        if not fnmatch.fnmatch(action.name.lower(), rule.tool.lower()):
            continue
        if rule.methods and action.method not in {method.upper() for method in rule.methods}:
            continue
        if rule.domains and not any(host == domain.lower() or host.endswith(f".{domain.lower()}") for domain in rule.domains):
            continue
        return rule
    return None


def _confirmation_token(action: ActionRequest) -> str:
    canonical = json.dumps({"name": action.name, "method": action.method, "target": action.target}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hmac.new(_CONFIRMATION_SECRET, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"confirm_{digest}"
