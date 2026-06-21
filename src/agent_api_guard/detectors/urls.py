from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from agent_api_guard.models import Finding, FindingCategory, GuardConfig, ScanContext, Severity
from agent_api_guard.normalize import NormalizedInput, URLRef


SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly"}
METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata.azure.internal"}


class URLRiskDetector:
    name = "urls"

    def __init__(self, config: GuardConfig | None = None) -> None:
        self.config = config or GuardConfig()

    def scan(self, normalized: NormalizedInput, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ref in normalized.urls:
            findings.extend(self._scan_url(ref))
        return findings

    def _scan_url(self, ref: URLRef) -> list[Finding]:
        parsed = urlparse(ref.url)
        host = (parsed.hostname or "").strip("[]").lower()
        findings: list[Finding] = []
        if not host:
            return findings

        if host in self.config.allowed_domains:
            return findings
        if host in self.config.blocked_domains:
            findings.append(self._finding("URL001", Severity.HIGH, "Blocked domain referenced", ref, ["blocked_domain"]))
        if parsed.scheme == "http":
            findings.append(self._finding("URL002", Severity.MEDIUM, "Non-HTTPS URL referenced", ref, ["plaintext_http"]))
        if parsed.username or parsed.password:
            findings.append(self._finding("URL003", Severity.HIGH, "URL contains embedded credentials", ref, ["embedded_credentials"]))
        if host in METADATA_HOSTS:
            findings.append(self._finding("URL004", Severity.HIGH, "Cloud metadata endpoint referenced", ref, ["metadata_endpoint"]))
        if host in SHORTENERS:
            findings.append(self._finding("URL005", Severity.MEDIUM, "URL shortener referenced", ref, ["shortener"]))
        if host.startswith("xn--") or ".xn--" in host:
            findings.append(self._finding("URL006", Severity.MEDIUM, "Punycode domain referenced", ref, ["punycode"]))
        self._scan_ip(host, ref, findings)
        return findings

    def _scan_ip(self, host: str, ref: URLRef, findings: list[Finding]) -> None:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            if host in {"localhost", "localhost.localdomain"} and not self.config.allow_localhost_urls:
                findings.append(self._finding("URL007", Severity.HIGH, "Localhost URL referenced", ref, ["localhost"]))
            return
        if ip.is_loopback and not self.config.allow_localhost_urls:
            findings.append(self._finding("URL008", Severity.HIGH, "Loopback IP URL referenced", ref, ["localhost"]))
        if (ip.is_private or ip.is_link_local) and not self.config.allow_private_ips:
            findings.append(self._finding("URL009", Severity.HIGH, "Private or link-local IP URL referenced", ref, ["private_ip"]))

    def _finding(self, rule_id: str, severity: Severity, title: str, ref: URLRef, tags: list[str]) -> Finding:
        return Finding(
            id=rule_id,
            category=FindingCategory.URL_RISK,
            severity=severity,
            title=title,
            description="Untrusted content references a URL that may be unsafe for an agent to fetch or follow.",
            evidence=ref.url,
            location=ref.location,
            detector=self.name,
            confidence=0.85,
            tags=tags,
            remediation="Do not fetch or follow this URL automatically unless policy explicitly allows it.",
        )
