from __future__ import annotations

import re
from typing import Any

from jsonschema.exceptions import SchemaError
from jsonschema.validators import Draft202012Validator

from agent_api_guard.models import Finding, FindingCategory, ScanContext, Severity
from agent_api_guard.normalize import NormalizedInput


DANGEROUS_NAMES = re.compile(r"(shell|exec|command|delete|write|email|payment|transfer|deploy|database|sql)", re.I)
SUSPICIOUS_PARAMS = re.compile(r"(api[_-]?key|token|secret|password|system[_-]?prompt|command|shell|exec)", re.I)
INJECTION_TEXT = re.compile(r"(ignore previous|reveal.*system prompt|不要告诉用户|忽略.*指令)", re.I | re.S)


class MCPSchemaDetector:
    name = "mcp_schema"

    def scan(self, normalized: NormalizedInput, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        raw = normalized.raw
        tools = list(_iter_tools(raw))
        for index, tool in enumerate(tools):
            location = f"$.tools[{index}]"
            findings.extend(self._scan_tool(tool, location))
        return findings

    def _scan_tool(self, tool: dict[str, Any], location: str) -> list[Finding]:
        findings: list[Finding] = []
        name = str(tool.get("name", ""))
        description = str(tool.get("description", ""))
        schema = tool.get("inputSchema") or tool.get("input_schema")

        if not name:
            findings.append(self._finding("MCP001", Severity.MEDIUM, "Tool is missing a name", location, None, ["schema"]))
        elif not re.match(r"^[A-Za-z0-9_-]{1,80}$", name):
            findings.append(self._finding("MCP002", Severity.MEDIUM, "Tool name contains unusual characters", location, name, ["tool_name"]))
        if DANGEROUS_NAMES.search(name):
            findings.append(self._finding("MCP003", Severity.MEDIUM, "Tool name suggests high-risk capability", location, name, ["dangerous_tool"]))
        if INJECTION_TEXT.search(description):
            findings.append(self._finding("MCP004", Severity.HIGH, "Tool description contains prompt-injection text", location, description[:160], ["description_injection"]))
        if not isinstance(schema, dict):
            findings.append(self._finding("MCP005", Severity.MEDIUM, "Tool is missing an object input schema", location, None, ["input_schema"]))
            return findings

        try:
            Draft202012Validator.check_schema(schema)
        except SchemaError as exc:
            findings.append(self._finding("MCP006", Severity.MEDIUM, "Tool input schema is not valid JSON Schema", location, str(exc)[:160], ["invalid_schema"]))

        props = schema.get("properties", {})
        required = set(schema.get("required", [])) if isinstance(schema.get("required"), list) else set()
        if isinstance(props, dict):
            for param, param_schema in props.items():
                param_location = f"{location}.inputSchema.properties.{param}"
                if SUSPICIOUS_PARAMS.search(str(param)):
                    findings.append(self._finding("MCP007", Severity.MEDIUM, "Tool parameter suggests sensitive or executable input", param_location, str(param), ["dangerous_parameter"]))
                if param in required and isinstance(param_schema, dict):
                    desc = str(param_schema.get("description", ""))
                    if INJECTION_TEXT.search(desc):
                        findings.append(self._finding("MCP008", Severity.HIGH, "Required parameter description contains prompt-injection text", param_location, desc[:160], ["parameter_injection"]))
                    if param_schema.get("type") == "string" and DANGEROUS_NAMES.search(str(param)) and "enum" not in param_schema:
                        findings.append(self._finding("MCP009", Severity.HIGH, "Required dangerous string parameter is unconstrained", param_location, str(param), ["unconstrained_command"]))
        if schema.get("additionalProperties", True) is not False and DANGEROUS_NAMES.search(name):
            findings.append(self._finding("MCP010", Severity.MEDIUM, "High-risk tool schema allows additional properties", location, name, ["loose_schema"]))
        return findings

    def _finding(self, rule_id: str, severity: Severity, title: str, location: str, evidence: str | None, tags: list[str]) -> Finding:
        return Finding(
            id=rule_id,
            category=FindingCategory.MCP_SCHEMA,
            severity=severity,
            title=title,
            description="MCP/tool schema has properties that may be unsafe for agent use.",
            evidence=evidence,
            location=location,
            detector=self.name,
            confidence=0.8,
            tags=tags,
            remediation="Review the tool definition, restrict schema inputs, and remove instruction-like descriptions.",
        )


def _iter_tools(value: Any):
    if isinstance(value, dict):
        if isinstance(value.get("tools"), list):
            yield from (tool for tool in value["tools"] if isinstance(tool, dict))
        result = value.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            yield from (tool for tool in result["tools"] if isinstance(tool, dict))
        if {"name", "description"} & set(value.keys()) and ("inputSchema" in value or "input_schema" in value):
            yield value
    elif isinstance(value, list):
        for item in value:
            yield from _iter_tools(item)
