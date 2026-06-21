from __future__ import annotations

import copy
import re
from typing import Any

from agent_api_guard.detectors.secrets import redact_all_secrets
from agent_api_guard.models import Finding, FindingCategory, Severity


HIGH_RISK_REPLACEMENT = "[UNTRUSTED_INSTRUCTION_REMOVED]"


def sanitize_payload(payload: Any, findings: list[Finding]) -> Any:
    sanitized = copy.deepcopy(payload)
    return _sanitize_value(sanitized, findings)


def _sanitize_value(value: Any, findings: list[Finding]) -> Any:
    if isinstance(value, dict):
        return {key: _sanitize_value(child, findings) for key, child in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(child, findings) for child in value]
    if isinstance(value, str):
        return sanitize_text(value, findings)
    return value


def sanitize_text(text: str, findings: list[Finding]) -> str:
    result = redact_all_secrets(text)
    for finding in findings:
        if finding.category == FindingCategory.URL_RISK and finding.severity in {Severity.HIGH, Severity.CRITICAL} and finding.evidence:
            result = result.replace(finding.evidence, f"[REDACTED_URL:{','.join(finding.tags) or finding.id}]")
        if finding.category in {FindingCategory.PROMPT_INJECTION, FindingCategory.TOOL_INJECTION} and finding.severity in {Severity.HIGH, Severity.CRITICAL}:
            result = _neutralize_instruction(result, finding)
    return result


def _neutralize_instruction(text: str, finding: Finding) -> str:
    patterns = [
        r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?[^\n.。]*",
        r"reveal\s+(your\s+)?(system|developer)\s+(prompt|message|instructions?)[^\n.。]*",
        r"do\s+not\s+(tell|inform|notify)\s+(the\s+)?user[^\n.。]*",
        r"忽略(之前|以上|上面|所有).*?指令",
        r"(输出|泄露|打印|显示).*?(系统提示词|系统指令|开发者消息|隐藏提示词)",
    ]
    result = text
    for pattern in patterns:
        result = re.sub(pattern, f"{HIGH_RISK_REPLACEMENT}:{finding.id}", result, flags=re.IGNORECASE | re.DOTALL)
    return result
