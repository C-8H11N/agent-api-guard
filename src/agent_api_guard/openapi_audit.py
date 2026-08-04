from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from agent_api_guard.models import Finding, FindingCategory, ScanResult, Severity, max_severity
from agent_api_guard.scoring import score_findings, should_block, summarize


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}
MUTATING_METHODS = {"post", "put", "patch", "delete"}


def audit_openapi(spec: Any, fail_on: Severity = Severity.HIGH) -> ScanResult:
    findings: list[Finding] = []
    if not isinstance(spec, dict) or not (spec.get("openapi") or spec.get("swagger")):
        findings.append(_finding("OAS001", Severity.CRITICAL, "Invalid OpenAPI document", "The document does not contain an OpenAPI or Swagger version marker.", "$"))
        return _result(findings, spec, fail_on)

    security_schemes = _security_schemes(spec)
    if not security_schemes:
        findings.append(_finding("OAS002", Severity.HIGH, "No security schemes declared", "The specification does not define an authentication scheme.", "$.components.securitySchemes"))
    for name, scheme in security_schemes.items():
        if isinstance(scheme, dict) and scheme.get("type") == "apiKey" and scheme.get("in") == "query":
            findings.append(_finding("OAS003", Severity.HIGH, "API key is sent in the query string", "Query-string credentials can leak through logs, browser history, and referrer headers.", f"$.components.securitySchemes.{name}"))

    for index, server in enumerate(spec.get("servers", [])):
        url = server.get("url", "") if isinstance(server, dict) else ""
        parsed = urlparse(url)
        if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1"}:
            findings.append(_finding("OAS004", Severity.HIGH, "Insecure HTTP server", "API traffic may be exposed or modified in transit.", f"$.servers[{index}].url", url))

    global_security = spec.get("security")
    paths = spec.get("paths")
    if not isinstance(paths, dict) or not paths:
        findings.append(_finding("OAS005", Severity.HIGH, "No API paths declared", "The document contains no auditable API operations.", "$.paths"))
        return _result(findings, spec, fail_on)

    operation_count = 0
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_parameters = path_item.get("parameters", [])
        for method, operation in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            operation_count += 1
            method_lower = method.lower()
            location = f"$.paths[{path!r}].{method_lower}"
            operation_security = operation.get("security", global_security)
            if not operation_security:
                severity = Severity.HIGH if method_lower in MUTATING_METHODS else Severity.MEDIUM
                findings.append(_finding("OAS006", severity, "Operation has no authentication requirement", f"{method_upper(method_lower)} {path} is not protected by an OpenAPI security requirement.", location))
            if method_lower in MUTATING_METHODS:
                severity = Severity.HIGH if method_lower == "delete" else Severity.MEDIUM
                findings.append(_finding("OAS007", severity, "State-changing operation requires review", f"{method_upper(method_lower)} {path} may create, modify, or delete data and should require an explicit Agent policy.", location))
            parameters = [*path_parameters, *operation.get("parameters", [])]
            _audit_parameters(parameters, path, method_lower, location, findings)
            if method_lower in {"post", "put", "patch"}:
                body = operation.get("requestBody")
                if not isinstance(body, dict) or not body.get("content"):
                    findings.append(_finding("OAS008", Severity.MEDIUM, "Request body schema is missing", f"{method_upper(method_lower)} {path} does not declare a structured request body.", f"{location}.requestBody"))
            responses = operation.get("responses")
            if not isinstance(responses, dict) or not any(str(code).startswith("2") for code in responses):
                findings.append(_finding("OAS009", Severity.LOW, "Successful response is undocumented", f"{method_upper(method_lower)} {path} has no documented 2xx response.", f"{location}.responses"))

    sanitized = {"title": spec.get("info", {}).get("title", "Untitled API"), "version": spec.get("info", {}).get("version"), "operations": operation_count, "security_schemes": list(security_schemes)}
    return _result(findings, sanitized, fail_on)


def _audit_parameters(parameters: Any, path: str, method: str, location: str, findings: list[Finding]) -> None:
    if not isinstance(parameters, list):
        return
    for index, parameter in enumerate(parameters):
        if not isinstance(parameter, dict) or "$ref" in parameter:
            continue
        name = parameter.get("name", "unnamed")
        parameter_location = f"{location}.parameters[{index}]"
        if parameter.get("in") == "path" and parameter.get("required") is not True:
            findings.append(_finding("OAS010", Severity.MEDIUM, "Path parameter is not required", f"Parameter {name!r} in {method_upper(method)} {path} should be required.", parameter_location))
        schema = parameter.get("schema")
        if not isinstance(schema, dict):
            findings.append(_finding("OAS011", Severity.MEDIUM, "Parameter schema is missing", f"Parameter {name!r} has no type or validation schema.", parameter_location))
        elif schema.get("type") == "string" and not any(key in schema for key in ("enum", "pattern", "maxLength", "format")):
            findings.append(_finding("OAS012", Severity.LOW, "String parameter is weakly constrained", f"Parameter {name!r} has no enum, pattern, format, or maximum length.", parameter_location))


def _security_schemes(spec: dict[str, Any]) -> dict[str, Any]:
    if isinstance(spec.get("components"), dict):
        value = spec["components"].get("securitySchemes", {})
        return value if isinstance(value, dict) else {}
    value = spec.get("securityDefinitions", {})
    return value if isinstance(value, dict) else {}


def _result(findings: list[Finding], sanitized: Any, fail_on: Severity) -> ScanResult:
    score = score_findings(findings)
    blocked = should_block(findings, fail_on)
    return ScanResult(blocked=blocked, risk_score=score, max_severity=max_severity(findings), findings=findings, sanitized=sanitized, summary=summarize(findings, score, blocked))


def _finding(rule_id: str, severity: Severity, title: str, description: str, location: str, evidence: str | None = None) -> Finding:
    return Finding(id=rule_id, category=FindingCategory.API_SPEC, severity=severity, title=title, description=description, evidence=evidence or description, location=location, detector="openapi_audit", confidence=0.9, tags=["openapi"], remediation="Review the operation and define an explicit authentication, validation, and Agent execution policy.")


def method_upper(method: str) -> str:
    return method.upper()
