"""Self-contained HTML security audit dashboard exporter."""

from __future__ import annotations

import html
from cloud_iam_pathfinder.compliance.mapper import ComplianceReport
from cloud_iam_pathfinder.graph.escalation_catalog import AttackGraphReport
from cloud_iam_pathfinder.graph.mermaid import render_mermaid
from cloud_iam_pathfinder.models import EnvironmentModel


def export_html(
    env: EnvironmentModel,
    compliance: ComplianceReport,
    graph_report: AttackGraphReport,
) -> str:
    """Render a standalone HTML audit report with Mermaid diagram visualization."""
    mermaid_src = html.escape(render_mermaid(graph_report))

    finding_rows = "\n".join(
        f"<tr><td><code>{html.escape(ef.finding.rule_id)}</code></td>"
        f"<td class='sev-{ef.finding.severity.value}'>{ef.finding.severity.value.upper()}</td>"
        f"<td>{html.escape(ef.finding.principal_name or '-')}</td>"
        f"<td>{html.escape(ef.finding.policy_name)}</td>"
        f"<td>{html.escape(ef.finding.title)}<br><small>{html.escape(ef.finding.evidence)}</small></td></tr>"
        for ef in compliance.enriched_findings
    )

    path_rows = "\n".join(
        f"<tr><td><strong>{p.risk_score}</strong></td>"
        f"<td class='sev-{p.severity.value}'>{p.severity.value.upper()}</td>"
        f"<td>{p.hop_count}</td>"
        f"<td><code>{html.escape(p.summary)}</code></td>"
        f"<td>{html.escape(' -> '.join(e.technique_id for e in p.edges))}</td></tr>"
        for p in graph_report.paths[:25]
    )

    control_badges = "".join(
        f"<span class='badge'>{html.escape(c.framework)} {html.escape(c.control_id)}</span>"
        for c in compliance.violated_controls
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Cloud IAM Pathfinder — Security Audit</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }}
    .container {{ max-width: 1180px; margin: 0 auto; }}
    h1, h2 {{ color: #f8fafc; }}
    .cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin: 1.5rem 0; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1rem 1.25rem; }}
    .card .num {{ font-size: 2rem; font-weight: 700; color: #38bdf8; }}
    .badge {{ display: inline-block; background: #334155; color: #f1f5f9; padding: 0.25rem 0.6rem; border-radius: 999px; margin: 0.2rem; font-size: 0.8rem; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; margin-bottom: 2rem; }}
    th, td {{ text-align: left; padding: 0.7rem 0.9rem; border-bottom: 1px solid #334155; vertical-align: top; }}
    th {{ background: #0f172a; color: #94a3b8; font-size: 0.85rem; text-transform: uppercase; }}
    .sev-critical {{ color: #f87171; font-weight: 700; }}
    .sev-high {{ color: #fb923c; font-weight: 700; }}
    .sev-medium {{ color: #facc15; font-weight: 700; }}
    .sev-low {{ color: #38bdf8; font-weight: 700; }}
    .mermaid-box {{ background: #f8fafc; color: #0f172a; padding: 1.25rem; border-radius: 10px; overflow-x: auto; }}
  </style>
  <script type="module">
    import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs';
    mermaid.initialize({{ startOnLoad: true }});
  </script>
</head>
<body>
  <div class="container">
    <h1>Cloud &amp; IAM Attack-Path Security Audit</h1>
    <p>Account <code>{html.escape(env.account_id)}</code> &bull; Sources: {len(env.source_files)}</p>
    <div class="cards">
      <div class="card"><div>Principals</div><div class="num">{len(env.principals)}</div></div>
      <div class="card"><div>Static Findings</div><div class="num">{compliance.total_findings}</div></div>
      <div class="card"><div>Attack Paths</div><div class="num">{compliance.total_attack_paths}</div></div>
      <div class="card"><div>Critical Findings</div><div class="num">{compliance.severity_counts['critical']}</div></div>
    </div>
    <h2>Impacted Compliance Controls</h2>
    <div>{control_badges or '<p>None</p>'}</div>
    <h2>Attack-Path Visualization</h2>
    <div class="mermaid-box"><pre class="mermaid">{mermaid_src}</pre></div>
    <h2>Privilege-Escalation Attack Paths</h2>
    <table>
      <thead><tr><th>Risk</th><th>Severity</th><th>Hops</th><th>Attack Path</th><th>Techniques</th></tr></thead>
      <tbody>{path_rows}</tbody>
    </table>
    <h2>Static IAM Misconfigurations</h2>
    <table>
      <thead><tr><th>Rule</th><th>Severity</th><th>Principal</th><th>Policy</th><th>Details</th></tr></thead>
      <tbody>{finding_rows}</tbody>
    </table>
  </div>
</body>
</html>
"""
