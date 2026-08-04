from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import typer

from agent_api_guard.config import load_config
from agent_api_guard.models import Severity
from agent_api_guard.normalize import parse_maybe_json
from agent_api_guard.openapi_audit import audit_openapi
from agent_api_guard.policy import ActionRequest, evaluate_action
from agent_api_guard.report import print_text_report, result_to_json, to_pretty_json
from agent_api_guard.scanner import Guard

app = typer.Typer(help="Local offline guard for Agent API, MCP, and tool outputs")


def _read_input(input_path: str) -> str:
    if input_path == "-":
        return sys.stdin.read()
    return Path(input_path).read_text(encoding="utf-8")


def _emit(result, output_format: str, fail_on: Severity) -> None:
    if output_format == "json":
        typer.echo(result_to_json(result))
    else:
        print_text_report(result)
    raise typer.Exit(1 if result.blocked else 0)


@app.command()
def scan(
    input: str = typer.Option(..., "--input", "-i", help="File path or '-' for stdin"),
    format: str = typer.Option("text", "--format", help="text or json"),
    fail_on: Severity = typer.Option(Severity.HIGH, "--fail-on"),
    config: Optional[str] = typer.Option(None, "--config"),
) -> None:
    guard_config = load_config(config)
    guard_config.fail_on = fail_on
    payload, _ = parse_maybe_json(_read_input(input))
    result = Guard(guard_config).scan_json(payload)
    _emit(result, format, fail_on)


@app.command("scan-text")
def scan_text(
    text: str = typer.Argument(...),
    format: str = typer.Option("text", "--format"),
    fail_on: Severity = typer.Option(Severity.HIGH, "--fail-on"),
    config: Optional[str] = typer.Option(None, "--config"),
) -> None:
    guard_config = load_config(config)
    guard_config.fail_on = fail_on
    result = Guard(guard_config).scan_text(text)
    _emit(result, format, fail_on)


@app.command("scan-mcp")
def scan_mcp(
    input: str = typer.Option(..., "--input", "-i", help="File path or '-' for stdin"),
    format: str = typer.Option("text", "--format"),
    fail_on: Severity = typer.Option(Severity.HIGH, "--fail-on"),
    config: Optional[str] = typer.Option(None, "--config"),
) -> None:
    guard_config = load_config(config)
    guard_config.fail_on = fail_on
    payload, _ = parse_maybe_json(_read_input(input))
    result = Guard(guard_config).scan_mcp_message(payload)
    _emit(result, format, fail_on)


@app.command("validate-tool-schema")
def validate_tool_schema(
    input: str = typer.Option(..., "--input", "-i", help="File path or '-' for stdin"),
    format: str = typer.Option("text", "--format"),
    fail_on: Severity = typer.Option(Severity.HIGH, "--fail-on"),
    config: Optional[str] = typer.Option(None, "--config"),
) -> None:
    guard_config = load_config(config)
    guard_config.fail_on = fail_on
    payload, _ = parse_maybe_json(_read_input(input))
    result = Guard(guard_config).validate_tool_schema(payload)
    _emit(result, format, fail_on)


@app.command()
def sanitize(
    input: str = typer.Option(..., "--input", "-i", help="File path or '-' for stdin"),
    output: Optional[str] = typer.Option(None, "--output", "-o"),
    config: Optional[str] = typer.Option(None, "--config"),
) -> None:
    payload, _ = parse_maybe_json(_read_input(input))
    result = Guard(load_config(config)).scan_json(payload)
    rendered = result.sanitized if isinstance(result.sanitized, str) else to_pretty_json(result.sanitized)
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
    else:
        typer.echo(rendered)


@app.command("audit-openapi")
def audit_openapi_command(
    input: str = typer.Option(..., "--input", "-i", help="OpenAPI JSON/YAML file or '-' for stdin"),
    format: str = typer.Option("text", "--format"),
    fail_on: Severity = typer.Option(Severity.HIGH, "--fail-on"),
) -> None:
    raw = _read_input(input)
    payload, parsed = parse_maybe_json(raw)
    if not parsed:
        import yaml
        payload = yaml.safe_load(raw)
    _emit(audit_openapi(payload, fail_on), format, fail_on)


@app.command("evaluate-action")
def evaluate_action_command(
    name: str = typer.Option(..., "--name"),
    method: str = typer.Option("GET", "--method"),
    target: str | None = typer.Option(None, "--target"),
    confirmed: bool = typer.Option(False, "--confirmed"),
) -> None:
    preflight = evaluate_action(ActionRequest(name=name, method=method.upper(), target=target))
    decision = evaluate_action(ActionRequest(name=name, method=method.upper(), target=target, user_confirmed=True, confirmation_token=preflight.confirmation_token)) if confirmed and preflight.confirmation_token else preflight
    typer.echo(to_pretty_json(decision.model_dump(mode="json")))
    raise typer.Exit(0 if decision.allowed else 2)
