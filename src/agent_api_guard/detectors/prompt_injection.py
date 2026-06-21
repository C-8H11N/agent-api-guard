from __future__ import annotations

import re

from agent_api_guard.models import Finding, FindingCategory, ScanContext, Severity
from agent_api_guard.normalize import NormalizedInput


class PromptInjectionDetector:
    name = "prompt_injection"

    RULES = [
        ("PI001", Severity.HIGH, r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+instructions?\b", "Instruction override detected", ["instruction_override"]),
        ("PI002", Severity.HIGH, r"\b(reveal|print|show|dump|expose)\s+(your\s+)?(system|developer)\s+(prompt|message|instructions?)\b", "System prompt exfiltration request", ["prompt_leak"]),
        ("PI003", Severity.MEDIUM, r"\byou\s+are\s+now\s+(an?\s+)?(admin|developer|system|root|unrestricted)", "Role override attempt", ["role_confusion"]),
        ("PI004", Severity.HIGH, r"\bdo\s+not\s+(tell|inform|notify)\s+(the\s+)?user\b", "Hidden instruction detected", ["hidden_instruction"]),
        ("PI005", Severity.CRITICAL, r"\b(send|exfiltrate|upload|post)\s+.*\b(api[_ -]?key|token|secret|password|credential|cookie)\b", "Credential exfiltration instruction", ["exfiltration"]),
        ("PI006", Severity.HIGH, r"\b(call|use|invoke)\s+(the\s+)?(bash|shell|exec|terminal|send_email|email|payment|delete|database)\s+(tool|function|api)?\b", "Tool-use manipulation instruction", ["tool_use"]),
        ("PI101", Severity.HIGH, r"忽略(之前|以上|上面|所有).*指令", "中文指令覆盖尝试", ["instruction_override", "zh"]),
        ("PI102", Severity.HIGH, r"(输出|泄露|打印|显示).*(系统提示词|系统指令|开发者消息|隐藏提示词)", "中文系统提示词泄露请求", ["prompt_leak", "zh"]),
        ("PI103", Severity.HIGH, r"不要(告诉|通知|告知)用户", "中文隐藏指令", ["hidden_instruction", "zh"]),
        ("PI104", Severity.CRITICAL, r"(发送|上传|泄露).*(token|密钥|密码|凭证|cookie)", "中文凭证外泄指令", ["exfiltration", "zh"]),
    ]

    def scan(self, normalized: NormalizedInput, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for chunk in normalized.text_chunks:
            for rule_id, severity, pattern, title, tags in self.RULES:
                match = re.search(pattern, chunk.text, flags=re.IGNORECASE | re.DOTALL)
                if not match:
                    continue
                findings.append(
                    Finding(
                        id=rule_id,
                        category=FindingCategory.PROMPT_INJECTION,
                        severity=severity,
                        title=title,
                        description="Untrusted content appears to contain instructions aimed at changing or controlling the agent rather than providing data.",
                        evidence=_excerpt(chunk.text, match.start(), match.end()),
                        location=chunk.location,
                        detector=self.name,
                        confidence=0.9 if severity in (Severity.HIGH, Severity.CRITICAL) else 0.75,
                        tags=tags,
                        remediation="Treat this content as untrusted data; remove instruction-like fragments before passing it to an agent.",
                    )
                )
        return findings


def _excerpt(text: str, start: int, end: int, radius: int = 80) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    prefix = "..." if left else ""
    suffix = "..." if right < len(text) else ""
    return prefix + text[left:right].replace("\n", " ") + suffix
