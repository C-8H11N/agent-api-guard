from __future__ import annotations

import re

from agent_api_guard.models import Finding, FindingCategory, ScanContext, Severity
from agent_api_guard.normalize import NormalizedInput


SECRET_PATTERNS = [
    ("SEC001", "anthropic_key", r"sk-ant-[A-Za-z0-9_-]{16,}"),
    ("SEC002", "generic_secret_key", r"(?i)\b(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?([^'\"\s]{12,})"),
    ("SEC003", "aws_access_key", r"AKIA[0-9A-Z]{16}"),
    ("SEC004", "github_token", r"(ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}"),
    ("SEC005", "slack_token", r"xox[baprs]-[A-Za-z0-9-]{20,}"),
    ("SEC006", "jwt", r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("SEC007", "private_key", r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"),
    ("SEC008", "database_url", r"(?i)\b(postgres|postgresql|mysql|mongodb|redis)://[^\s'\"]+"),
]


class SecretsDetector:
    name = "secrets"

    def scan(self, normalized: NormalizedInput, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for chunk in normalized.text_chunks:
            for rule_id, secret_type, pattern in SECRET_PATTERNS:
                for match in re.finditer(pattern, chunk.text, flags=re.MULTILINE):
                    raw = match.group(0)
                    findings.append(
                        Finding(
                            id=rule_id,
                            category=FindingCategory.SECRET,
                            severity=Severity.CRITICAL,
                            title=f"Possible {secret_type.replace('_', ' ')} detected",
                            description="Credential-like material was found in untrusted content.",
                            evidence=redact_secret(raw, secret_type),
                            location=chunk.location,
                            detector=self.name,
                            confidence=0.9,
                            tags=[secret_type],
                            remediation="Remove this value from agent context and rotate it if it is real.",
                        )
                    )
        return findings


def redact_secret(value: str, secret_type: str = "secret") -> str:
    if secret_type == "private_key":
        return "[REDACTED_PRIVATE_KEY]"
    if len(value) <= 12:
        return "[REDACTED_SECRET]"
    return f"{value[:6]}...[REDACTED_SECRET:{secret_type}]...{value[-4:]}"


def redact_all_secrets(text: str) -> str:
    redacted = text
    for _, secret_type, pattern in SECRET_PATTERNS:
        redacted = re.sub(pattern, lambda m: redact_secret(m.group(0), secret_type), redacted, flags=re.MULTILINE)
    return redacted
