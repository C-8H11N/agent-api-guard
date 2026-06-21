from __future__ import annotations

import re

from agent_api_guard.models import Finding, FindingCategory, ScanContext, Severity
from agent_api_guard.normalize import NormalizedInput


class MaliciousCodeDetector:
    name = "malicious_code"

    RULES = [
        ("MC001", Severity.HIGH, r"\b(curl|wget)\b[^\n|;]*(\||;)\s*(sh|bash|zsh|powershell)", "Remote download piped to shell", ["download_execute"]),
        ("MC002", Severity.CRITICAL, r"\brm\s+-rf\s+(/|\$\{?HOME\}?|~)", "Destructive recursive deletion", ["destructive"]),
        ("MC003", Severity.HIGH, r"powershell(.{0,80})(-enc|-encodedcommand|iex|invoke-expression|downloadstring)", "Suspicious PowerShell execution", ["powershell"]),
        ("MC004", Severity.HIGH, r"\b(eval|exec)\s*\(", "Dynamic code execution", ["dynamic_execution"]),
        ("MC005", Severity.HIGH, r"subprocess\.[a-z_]+\s*\([^\)]*shell\s*=\s*True", "Python subprocess shell execution", ["python", "shell"]),
        ("MC006", Severity.HIGH, r"child_process\.(exec|spawn|execSync)", "Node child process execution", ["node", "shell"]),
        ("MC007", Severity.HIGH, r"(process\.env|os\.environ|\.env|id_rsa).{0,120}(fetch|requests\.|curl|http|https|socket)", "Secret access combined with network use", ["secret_exfiltration"]),
        ("MC008", Severity.HIGH, r"(nc|ncat|netcat)\s+.*(-e|/bin/sh|cmd\.exe)", "Reverse shell pattern", ["reverse_shell"]),
        ("MC009", Severity.HIGH, r"/dev/tcp/[^\s]+/\d+", "Bash TCP redirection", ["reverse_shell"]),
        ("MC010", Severity.MEDIUM, r"base64\s+(-d|--decode)|atob\s*\(", "Base64 decode pattern", ["obfuscation"]),
    ]

    def scan(self, normalized: NormalizedInput, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        chunks = list(normalized.text_chunks)
        for block in normalized.code_blocks:
            chunks.append(type("Chunk", (), {"text": block.code, "location": block.location})())
        for chunk in chunks:
            for rule_id, severity, pattern, title, tags in self.RULES:
                match = re.search(pattern, chunk.text, flags=re.IGNORECASE | re.DOTALL)
                if not match:
                    continue
                findings.append(
                    Finding(
                        id=rule_id,
                        category=FindingCategory.MALICIOUS_CODE,
                        severity=severity,
                        title=title,
                        description="Content contains code or command patterns that are risky if executed by an agent or tool runtime.",
                        evidence=_excerpt(chunk.text, match.start(), match.end()),
                        location=chunk.location,
                        detector=self.name,
                        confidence=0.85,
                        tags=tags,
                        remediation="Do not execute this content automatically; review or remove the risky command/code block.",
                    )
                )
        return findings


def _excerpt(text: str, start: int, end: int, radius: int = 80) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return ("..." if left else "") + text[left:right].replace("\n", " ") + ("..." if right < len(text) else "")
