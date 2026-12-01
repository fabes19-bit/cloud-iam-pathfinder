"""CLI entrypoint for Cloud & IAM Attack-Path Analyzer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional
import typer
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from cloud_iam_pathfinder.ai import GeminiIAMAnalyst, remediate_with_verification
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


@app.command()
def remediate(
    target: Path = typer.Argument(..., help="Path to IAM JSON, Terraform .tf file, or directory."),
    principal: str = typer.Option(..., "--principal", "-p", help="Principal name to remediate."),
    policy: Optional[str] = typer.Option(None, "--policy", help="Target policy name (defaults to first effective policy)."),
    intent: str = typer.Option(
        "Read-only artifact deployment and non-privileged status checks",
        "--intent",
        "-i",
        help="Intended business/workload purpose for least-privilege scoping.",
    ),
    model: str = typer.Option("gemini-4-hydrogen", "--model", "-m", help="Gemini 4 model ID."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Optional path to write least-privilege policy JSON."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print the sanitized Gemini prompt payload without calling the API."),
) -> None:
    """Use Gemini Interactions API to rewrite an over-permissive policy and verify mitigation."""
    env = load_environment(target)
    effective = env.get_effective_policies(principal)
    if not effective:
        console.print(f"[red]No effective policies found for principal '{principal}'.[/red]")
        raise typer.Exit(code=1)

    target_policy = policy or effective[0].name
    if dry_run:
        from cloud_iam_pathfinder.ai.gemini_analyst import _build_remediation_prompt

        prompt = _build_remediation_prompt(env, principal, target_policy, intent)
        console.print(Panel(prompt, title=f"Dry-Run Gemini Prompt ({model})", border_style="yellow"))
        return

    try:
        analyst = GeminiIAMAnalyst(model=model)
        plan, verification = remediate_with_verification(
            env=env,
            principal_name=principal,
            policy_name=target_policy,
            workload_intent=intent,
            analyst=analyst,
        )
    except Exception as exc:
        console.print(f"[red]Gemini remediation failed:[/red] {exc}")
        raise typer.Exit(code=1)

    console.print(Panel(plan.risk_summary, title=f"Gemini Risk Analysis ({model})", border_style="cyan"))

    policy_json = json.dumps(plan.to_iam_policy_dict(), indent=2)
    console.print(Syntax(policy_json, "json", theme="monokai", line_numbers=False))

    if verification.unified_diff:
        console.print(Syntax(verification.unified_diff, "diff", theme="monokai"))

    status_color = "green" if verification.verified_mitigated else "yellow"
    console.print(
        f"[{status_color}]Closed-Loop Verification:[/{status_color}] "
        f"attack paths {verification.before_path_count} -> {verification.after_path_count} "
        f"(eliminated {verification.paths_eliminated}), "
        f"static findings {verification.before_finding_count} -> {verification.after_finding_count}, "
        f"verified_mitigated={verification.verified_mitigated}"
    )

    if out:
        out.write_text(policy_json + "\n", encoding="utf-8")
        console.print(f"[cyan]Saved least-privilege policy to {out}[/cyan]")


if __name__ == "__main__":
    app()
