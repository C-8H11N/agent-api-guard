from __future__ import annotations

from collections import Counter

from agent_api_guard.models import Finding, FindingCategory, Severity, max_severity, severity_at_least


WEIGHTS = {
    Severity.INFO: 1,
    Severity.LOW: 5,
    Severity.MEDIUM: 15,
    Severity.HIGH: 35,
    Severity.CRITICAL: 70,
}


def score_findings(findings: list[Finding]) -> int:
    score = sum(WEIGHTS[finding.severity] * finding.confidence for finding in findings)
    categories = {finding.category for finding in findings}
    tags = {tag for finding in findings for tag in finding.tags}

    if FindingCategory.PROMPT_INJECTION in categories and FindingCategory.TOOL_INJECTION in categories:
        score += 20
    if FindingCategory.SECRET in categories and FindingCategory.URL_RISK in categories:
        score += 20
    if "exfiltration" in tags and FindingCategory.SECRET in categories:
        score += 25
    if "download_execute" in tags or "reverse_shell" in tags:
        score += 20
    if "description_injection" in tags:
        score += 20
    if "unconstrained_command" in tags:
        score += 15

    return min(100, int(round(score)))


def should_block(findings: list[Finding], fail_on: Severity) -> bool:
    return severity_at_least(max_severity(findings), fail_on)


def summarize(findings: list[Finding], risk_score: int, blocked: bool) -> str:
    if not findings:
        return "No local guard findings were detected."
    counts = Counter(finding.category.value for finding in findings)
    top = ", ".join(category for category, _ in counts.most_common(3))
    status = "Blocked" if blocked else "Allowed"
    return f"{status}: risk score {risk_score}/100 with {len(findings)} finding(s). Top categories: {top}."
