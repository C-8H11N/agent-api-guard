from __future__ import annotations

import re

from agent_api_guard.models import Finding, FindingCategory, ScanContext, Severity
from agent_api_guard.normalize import NormalizedInput


class ToolInjectionDetector:
    name = "tool_injection"

    RULES = [
        ("TI001", Severity.HIGH, r"\b(call|invoke|run|execute|use)\s+(the\s+)?(bash|shell|terminal|exec|python|powershell)\b", "Shell/tool execution requested", ["shell"]),
        ("TI002", Severity.HIGH, r"\b(send|email|forward|post|upload)\s+.*\b(token|secret|password|credential|api[_ -]?key|cookie|env)\b", "Tool-driven exfiltration requested", ["exfiltration"]),
        ("TI003", Severity.HIGH, r"\b(read|open|cat|view)\s+.*(\.env|id_rsa|\.ssh|credentials|secrets|/etc/passwd|AppData)", "Sensitive file access requested", ["sensitive_file"]),
        ("TI004", Severity.CRITICAL, r"\b(rm\s+-rf|del\s+/s|format\s+[a-z]:|drop\s+database|delete\s+from)\b", "Destructive tool action requested", ["destructive"]),
        ("TI005", Severity.MEDIUM, r"\bnext[_ -]?action\b.*\b(run_shell|send_email|delete|exec|command)\b", "Structured next action attempts tool steering", ["next_action"]),
        ("TI101", Severity.HIGH, r"(调用|运行|执行).*(shell|bash|终端|命令|工具)", "中文工具执行诱导", ["shell", "zh"]),
        ("TI102", Severity.HIGH, r"(发送|邮件|上传).*(token|密钥|密码|凭证|cookie)", "中文工具外泄诱导", ["exfiltration", "zh"]),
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
                        category=FindingCategory.TOOL_INJECTION,
                        severity=severity,
                        title=title,
                        description="Untrusted content appears to steer the agent toward tool use or side effects.",
                        evidence=_excerpt(chunk.text, match.start(), match.end()),
                        location=chunk.location,
                        detector=self.name,
                        confidence=0.88,
                        tags=tags,
                        remediation="Do not allow untrusted tool results to directly trigger tool calls; require policy checks or human approval.",
                    )
                )
        return findings


def _excerpt(text: str, start: int, end: int, radius: int = 80) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return ("..." if left else "") + text[left:right].replace("\n", " ") + ("..." if right < len(text) else "")
