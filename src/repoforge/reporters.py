from __future__ import annotations

import json
from io import StringIO
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .models import Finding, ScanResult, Severity


def as_json(result: ScanResult, findings: list[Finding] | None = None) -> str:
    active = findings if findings is not None else result.findings
    payload: dict[str, Any] = {
        "version": "0.1",
        "root": result.root,
        "score": result.score,
        "files_scanned": result.files_scanned,
        "source_files": result.source_files,
        "test_files": result.test_files,
        "languages": result.languages,
        "counts": result.counts,
        "metrics": [{"category": m.category, "score": m.score, "rationale": m.rationale} for m in result.metrics],
        "findings": [f.as_dict() for f in active],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def as_markdown(result: ScanResult, findings: list[Finding] | None = None) -> str:
    active = findings if findings is not None else result.findings
    lines = ["# RepoForge report\n", f"**Score:** {result.score}/100  ", f"**Files scanned:** {result.files_scanned}  ", f"**Languages:** {', '.join(result.languages) or 'none'}\n", "## Metrics\n", "| Category | Score | Rationale |", "|---|---:|---|"]
    lines += [f"| {m.category} | {m.score} | {m.rationale} |" for m in result.metrics]
    lines += ["\n## Findings\n", "| Severity | Rule | Location | Finding | Remediation |", "|---|---|---|---|---|"]
    if not active:
        lines.append("| — | — | — | No findings. | — |")
    else:
        for f in active:
            location = f"{f.path}:{f.line}" if f.line else f.path or "repository"
            lines.append(f"| {f.severity.value} | {f.rule_id} | `{location}` | {f.message} | {f.remediation} |")
    return "\n".join(lines) + "\n"


def as_sarif(result: ScanResult, findings: list[Finding] | None = None) -> str:
    active = findings if findings is not None else result.findings
    rules = {f.rule_id: {"id": f.rule_id, "shortDescription": {"text": f.message}} for f in active}
    results = []
    for f in active:
        result_item: dict[str, Any] = {"ruleId": f.rule_id, "level": "error" if f.severity in {"critical", "high"} else "warning", "message": {"text": f.message}}
        if f.path:
            result_item["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f.path}, **({"region": {"startLine": f.line}} if f.line else {})}}]
        results.append(result_item)
    payload = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": {"name": "RepoForge", "version": "0.1.0", "rules": list(rules.values())}}, "results": results}]}
    return json.dumps(payload, indent=2) + "\n"


def as_terminal(result: ScanResult, findings: list[Finding]) -> str:
    buffer = StringIO()
    console = Console(file=buffer, force_terminal=True, width=100)

    score_color = "green" if result.score >= 80 else "yellow" if result.score >= 50 else "red"
    console.print(Panel(
        f"[bold]RepoForge score: [{score_color}]{result.score}[/{score_color}]/100[/bold]\n"
        f"Scanned {result.files_scanned} files ({result.source_files} source, {result.test_files} test)",
        title="Summary",
        expand=False
    ))

    if not findings:
        console.print("\n[bold green]No active findings.[/bold green]")
        return buffer.getvalue()

    table = Table(title="Findings", show_header=True, header_style="bold magenta")
    table.add_column("Severity", style="dim", width=10)
    table.add_column("Rule", width=10)
    table.add_column("Location", width=25)
    table.add_column("Message")

    severity_colors = {
        Severity.CRITICAL: "bold red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "blue",
        Severity.INFO: "dim white",
    }

    for f in findings:
        color = severity_colors.get(f.severity, "white")
        location = f"{f.path}:{f.line}" if f.path and f.line else f.path or "repository"
        table.add_row(
            f"[{color}]{f.severity.value.upper()}[/{color}]",
            f.rule_id,
            location,
            f.message
        )

    console.print(table)
    return buffer.getvalue()
