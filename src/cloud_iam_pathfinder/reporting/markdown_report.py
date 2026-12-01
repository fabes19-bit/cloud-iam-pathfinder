"""Markdown executive and technical security audit report exporter."""

from __future__ import annotations

from cloud_iam_pathfinder.compliance.mapper import ComplianceReport
from cloud_iam_pathfinder.graph.escalation_catalog import AttackGraphReport
from cloud_iam_pathfinder.graph.mermaid import render_mermaid
from cloud_iam_pathfinder.models import EnvironmentModel


def export_markdown(
    env: EnvironmentModel,
    compliance: ComplianceReport,
    graph_report: AttackGraphReport,
) -> str:
    """Generate a Markdown security audit report with compliance matrix and Mermaid graph."""
    lines: list[str] = [
        "# Cloud & IAM Security Audit Report",
        "",
        "## Executive Summary",
        "",
        f"- **AWS Account Scope:** `{env.account_id}`",
        f"- **Principals Analyzed:** {len(env.principals)}",
        f"- **Static Misconfigurations:** {compliance.total_findings}",
        f"- **Privilege-Escalation Attack Paths:** {compliance.total_attack_paths}",
        f"- **Highest Severity Observed:** `{compliance.max_severity.value.upper()}`",
        "",
        "### Findings by Severity",
        "",
        "| Critical | High | Medium | Low | Info |",
        "|---:|---:|---:|---:|---:|",
        (
            f"| {compliance.severity_counts['critical']} "
            f"| {compliance.severity_counts['high']} "
            f"| {compliance.severity_counts['medium']} "
            f"| {compliance.severity_counts['low']} "
            f"| {compliance.severity_counts['info']} |"
        ),
        "",
        "## Compliance Controls Impacted",
        "",
        "| Framework | Control ID | Title |",
        "|---|---|---|",
    ]
    for ctrl in compliance.violated_controls:
        lines.append(f"| {ctrl.framework} | `{ctrl.control_id}` | {ctrl.title} |")

    lines.extend(
        [
            "",
            "## Static IAM Findings",
            "",
            "| Rule | Severity | Principal | Policy | Evidence |",
            "|---|---|---|---|---|",
        ]
    )
    for ef in compliance.enriched_findings:
        f = ef.finding
        lines.append(
            f"| `{f.rule_id}` | **{f.severity.value.upper()}** | `{f.principal_name or '-'}` "
            f"| `{f.policy_name}` | `{f.evidence}` |"
        )

    lines.extend(
        [
            "",
            "## Privilege-Escalation Attack Paths",
            "",
            "| Risk | Severity | Hops | Path | Techniques |",
            "|---:|---|---:|---|---|",
        ]
    )
    for path in graph_report.paths[:25]:
        techs = " -> ".join(f"{e.technique_id} ({e.mitre_id})" for e in path.edges)
        lines.append(
            f"| {path.risk_score} | **{path.severity.value.upper()}** | {path.hop_count} "
            f"| `{path.summary}` | {techs} |"
        )

    mermaid_diagram = render_mermaid(graph_report).strip()
    lines.extend(
        [
            "",
            "## Attack-Path Graph",
            "",
            "```mermaid",
            mermaid_diagram,
            "```",
            "",
        ]
    )
    return "\n".join(lines)
