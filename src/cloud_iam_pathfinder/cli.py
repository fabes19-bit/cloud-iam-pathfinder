"""CLI entrypoint for Cloud & IAM Attack-Path Analyzer."""

from __future__ import annotations

from pathlib import Path
from typing import Optional
import typer
from rich.console import Console
from rich.table import Table

from cloud_iam_pathfinder.analyzer import analyze_static_misconfigurations
from cloud_iam_pathfinder.graph import analyze_attack_paths, render_mermaid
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


@app.command()
def graph(
    target: Path = typer.Argument(..., help="Path to IAM JSON, Terraform .tf file, or directory."),
    source: Optional[str] = typer.Option(None, "--source", "-s", help="Filter attack paths starting from this principal."),
    mermaid_out: Optional[Path] = typer.Option(None, "--mermaid", "-m", help="Optional path to save Mermaid attack-path diagram."),
) -> None:
    """Build the IAM privilege-escalation graph and discover multi-hop attack paths."""
    env = load_environment(target)
    report = analyze_attack_paths(env, source_principal=source)

    console.print(
        f"[bold]Graph built:[/bold] {len(report.nodes)} nodes, {len(report.edges)} edges, "
        f"[red]{len(report.paths)} attack path(s)[/red] discovered."
    )

    if report.paths:
        table = Table(title="Privilege-Escalation Attack Paths", show_lines=True)
        table.add_column("Risk", justify="right", style="bold")
        table.add_column("Severity")
        table.add_column("Hops", justify="right")
        table.add_column("Attack Path")
        table.add_column("Techniques & MITRE")

        for p in report.paths:
            sev_style = _SEV_STYLE[p.severity]
            techs = " -> ".join(f"{e.technique_id} ({e.mitre_id})" for e in p.edges)
            table.add_row(
                str(p.risk_score),
                f"[{sev_style}]{p.severity.value.upper()}[/{sev_style}]",
                str(p.hop_count),
                p.summary,
                techs,
            )
        console.print(table)
    else:
        console.print("[green]No privilege-escalation paths discovered.[/green]")

    if mermaid_out:
        mermaid_text = render_mermaid(report)
        mermaid_out.write_text(mermaid_text, encoding="utf-8")
        console.print(f"[cyan]Saved Mermaid attack graph to {mermaid_out}[/cyan]")


if __name__ == "__main__":
    app()
