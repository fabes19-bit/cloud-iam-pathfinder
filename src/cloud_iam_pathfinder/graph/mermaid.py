"""Mermaid flowchart exporter for IAM attack-path visualization."""

from __future__ import annotations

import re
from cloud_iam_pathfinder.graph.escalation_catalog import AttackGraphReport, EFFECTIVE_ADMIN_NODE


def _node_id(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", name)


def render_mermaid(report: AttackGraphReport) -> str:
    """Render discovered attack paths (or full attack edges) as a Mermaid flowchart."""
    lines = ["flowchart LR"]
    lines.append("    classDef attacker fill:#fff3cd,stroke:#d97706,stroke-width:2px,color:#111;")
    lines.append("    classDef pivot fill:#fde68a,stroke:#b45309,stroke-width:1.5px,color:#111;")
    lines.append("    classDef target fill:#fecaca,stroke:#dc2626,stroke-width:2.5px,color:#111;")

    active_edges = []
    seen_edge_keys: set[tuple[str, str, str]] = set()
    for path in report.paths:
        for e in path.edges:
            key = (e.source, e.target, e.technique_id)
            if key not in seen_edge_keys:
                seen_edge_keys.add(key)
                active_edges.append(e)

    if not active_edges:
        active_edges = report.edges

    all_targets = set(report.admin_targets) | set(report.crown_jewels)
    entry_sources = {p.source for p in report.paths}

    declared: set[str] = set()
    for edge in active_edges:
        for node in (edge.source, edge.target):
            if node in declared:
                continue
            declared.add(node)
            nid = _node_id(node)
            label = "EFFECTIVE ADMIN" if node == EFFECTIVE_ADMIN_NODE else node
            lines.append(f'    {nid}["{label}"]')
            if node in all_targets:
                lines.append(f"    class {nid} target;")
            elif node in entry_sources:
                lines.append(f"    class {nid} attacker;")
            else:
                lines.append(f"    class {nid} pivot;")

        src_id = _node_id(edge.source)
        dst_id = _node_id(edge.target)
        label = f"{edge.technique_id}: {', '.join(edge.required_actions)}"
        lines.append(f'    {src_id} -->|"{label}"| {dst_id}')

    return "\n".join(lines) + "\n"
