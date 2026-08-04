from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingCategory(str, Enum):
    PROMPT_INJECTION = "prompt_injection"
    TOOL_INJECTION = "tool_injection"
    MALICIOUS_CODE = "malicious_code"
    SECRET = "secret"
    URL_RISK = "url_risk"
    MCP_SCHEMA = "mcp_schema"
    PARSE_ERROR = "parse_error"
    API_SPEC = "api_spec"
    ACCESS_POLICY = "access_policy"


SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Finding(BaseModel):
    id: str
    category: FindingCategory
    severity: Severity
    title: str
    description: str
    evidence: str | None = None
    location: str | None = None
    detector: str
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    tags: list[str] = Field(default_factory=list)
    remediation: str | None = None


class ScanContext(BaseModel):
    source: str | None = None
    content_type: str | None = None
    tool_name: str | None = None
    mcp_method: str | None = None
    trusted: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class GuardConfig(BaseModel):
    fail_on: Severity = Severity.HIGH
    enable_sanitization: bool = True
    redact_secrets: bool = True
    allow_private_ips: bool = False
    allow_localhost_urls: bool = False
    allowed_domains: list[str] = Field(default_factory=list)
    blocked_domains: list[str] = Field(default_factory=list)
    enabled_detectors: list[str] = Field(
        default_factory=lambda: [
            "prompt_injection",
            "tool_injection",
            "malicious_code",
            "secrets",
            "urls",
            "mcp_schema",
        ]
    )


class ScanResult(BaseModel):
    blocked: bool
    risk_score: int = Field(ge=0, le=100)
    max_severity: Severity
    findings: list[Finding]
    sanitized: Any | None = None
    summary: str


def severity_at_least(value: Severity, threshold: Severity) -> bool:
    return SEVERITY_ORDER[value] >= SEVERITY_ORDER[threshold]


def max_severity(findings: list[Finding]) -> Severity:
    if not findings:
        return Severity.INFO
    return max((finding.severity for finding in findings), key=lambda item: SEVERITY_ORDER[item])
