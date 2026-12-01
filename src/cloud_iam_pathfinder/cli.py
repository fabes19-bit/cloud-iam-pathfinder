"""CLI entrypoint for Cloud & IAM Attack-Path Analyzer."""

from __future__ import annotations

from pathlib import Path
import typer
from rich.console import Console
from rich.table import Table

from cloud_iam_pathfinder.analyzer import analyze_static_misconfigurations
from cloud_iam_pathfinder.models import Severity
from cloud_iam_pathfinder.parser import load_environment

app = typer.Typer(
    name="cloud-iam-pathfinder",
    help="Cloud & IAM Attack-Path Analyzer with Gemini-powered verified remediation.",
    no_args_is_help=True,
)
console = Console()


@app.callback()
def main() -> None:
    """Cloud & IAM Attack-Path Analyzer CLI."""


_SEV_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


@app.command()
def scan(
    target: Path = typer.Argument(..., help="Path to IAM JSON, Terraform .tf file, or directory."),
) -> None:
    """Parse IAM/IaC definitions and run deterministic static security checks."""
    env = load_environment(target)
    findings = analyze_static_misconfigurations(env)

    console.print(
        f"[bold]Loaded[/bold] {len(env.principals)} principals, "
        f"{len(env.policies)} policies, {len(env.resources)} resources "
        f"from {len(env.source_files)} file(s)."
    )

    if not findings:
        console.print("[green]No static IAM misconfigurations detected.[/green]")
        return

    table = Table(title="Static IAM Security Findings", show_lines=True)
    table.add_column("Rule", style="bold")
    table.add_column("Severity")
    table.add_column("Principal")
    table.add_column("Policy")
    table.add_column("Finding")

    for f in findings:
        sev_style = _SEV_STYLE[f.severity]
        table.add_row(
            f.rule_id,
            f"[{sev_style}]{f.severity.value.upper()}[/{sev_style}]",
            f.principal_name or "-",
            f.policy_name,
            f"{f.title}\n[dim]{f.evidence}[/dim]",
        )
    console.print(table)


if __name__ == "__main__":
    app()
