from __future__ import annotations

import json
from typing import Any

from rich.console import Console
from rich.table import Table

from agent_api_guard.models import ScanResult


SEVERITY_STYLES = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "blue",
    "info": "dim",
}


def result_to_json(result: ScanResult) -> str:
    return json.dumps(result.model_dump(mode="json"), ensure_ascii=False, indent=2)


def print_text_report(result: ScanResult) -> None:
    console = Console()
    status = "BLOCKED" if result.blocked else "ALLOWED"
    style = "bold red" if result.blocked else "bold green"
    console.print(f"[{style}]{status}[/] risk={result.risk_score}/100 max={result.max_severity.value} findings={len(result.findings)}")
    console.print(result.summary)
    table = Table(show_header=True, header_style="bold")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Title")
    table.add_column("Evidence")
    table.add_column("Location")
    for finding in result.findings:
        sev = finding.severity.value
        table.add_row(
            f"[{SEVERITY_STYLES.get(sev, '')}]{sev}[/]",
            finding.category.value,
            finding.title,
            finding.evidence or "",
            finding.location or "",
        )
    console.print(table)


def to_pretty_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)
