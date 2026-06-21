from __future__ import annotations

from typing import Any

from agent_api_guard.detectors import (
    MaliciousCodeDetector,
    MCPSchemaDetector,
    PromptInjectionDetector,
    SecretsDetector,
    ToolInjectionDetector,
    URLRiskDetector,
)
from agent_api_guard.models import GuardConfig, ScanContext, ScanResult, max_severity
from agent_api_guard.normalize import normalize
from agent_api_guard.sanitizer import sanitize_payload
from agent_api_guard.scoring import score_findings, should_block, summarize


class Guard:
    def __init__(self, config: GuardConfig | None = None) -> None:
        self.config = config or GuardConfig()
        self.detectors = {
            "prompt_injection": PromptInjectionDetector(),
            "tool_injection": ToolInjectionDetector(),
            "malicious_code": MaliciousCodeDetector(),
            "secrets": SecretsDetector(),
            "urls": URLRiskDetector(self.config),
            "mcp_schema": MCPSchemaDetector(),
        }

    def scan_text(self, text: str, context: ScanContext | dict[str, Any] | None = None) -> ScanResult:
        return self._scan(text, _context(context, content_type="text"))

    def scan_json(self, payload: Any, context: ScanContext | dict[str, Any] | None = None) -> ScanResult:
        return self._scan(payload, _context(context, content_type="json"))

    def scan_mcp_message(self, payload: Any, context: ScanContext | dict[str, Any] | None = None) -> ScanResult:
        return self._scan(payload, _context(context, content_type="mcp"))

    def validate_tool_schema(self, schema: Any, context: ScanContext | dict[str, Any] | None = None) -> ScanResult:
        return self._scan(schema, _context(context, content_type="tool_schema"), detector_names=["prompt_injection", "tool_injection", "secrets", "mcp_schema"])

    def _scan(self, payload: Any, context: ScanContext, detector_names: list[str] | None = None) -> ScanResult:
        normalized = normalize(payload)
        enabled = detector_names or self.config.enabled_detectors
        findings = []
        for name in enabled:
            detector = self.detectors.get(name)
            if detector is None:
                continue
            findings.extend(detector.scan(normalized, context))
        findings = _dedupe(findings)
        risk_score = score_findings(findings)
        blocked = should_block(findings, self.config.fail_on)
        sanitized = sanitize_payload(normalized.raw, findings) if self.config.enable_sanitization else None
        return ScanResult(
            blocked=blocked,
            risk_score=risk_score,
            max_severity=max_severity(findings),
            findings=findings,
            sanitized=sanitized,
            summary=summarize(findings, risk_score, blocked),
        )


def _context(context: ScanContext | dict[str, Any] | None, content_type: str) -> ScanContext:
    if context is None:
        return ScanContext(content_type=content_type)
    if isinstance(context, ScanContext):
        if context.content_type is None:
            context.content_type = content_type
        return context
    return ScanContext(content_type=content_type, **context)


def _dedupe(findings):
    seen = set()
    unique = []
    for finding in findings:
        key = (finding.id, finding.location, finding.evidence)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique
