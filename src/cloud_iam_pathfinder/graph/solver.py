"""Attack-path graph solver and blast-radius calculator."""

from __future__ import annotations

from collections import defaultdict
from cloud_iam_pathfinder.models import EnvironmentModel, Severity
from cloud_iam_pathfinder.graph.builder import build_attack_graph
from cloud_iam_pathfinder.graph.escalation_catalog import (
    AttackEdge,
    AttackGraphReport,
    AttackPath,
    EFFECTIVE_ADMIN_NODE,
)


def _score_path(edges: list[AttackEdge], target: str, admin_targets: set[str]) -> tuple[int, Severity]:
    base = 95 if target in admin_targets else 82
    penalty = max(0, (len(edges) - 1) * 4)
    has_condition_barrier = any("MFA/ExternalId/Org" in e.condition_notes for e in edges)
    if has_condition_barrier:
        base -= 18
    score = max(10, min(100, base - penalty))
    if score >= 85:
        sev = Severity.CRITICAL
    elif score >= 65:
        sev = Severity.HIGH
    elif score >= 40:
        sev = Severity.MEDIUM
    else:
        sev = Severity.LOW
    return score, sev


def analyze_attack_paths(
    env: EnvironmentModel,
    source_principal: str | None = None,
    max_depth: int = 6,
) -> AttackGraphReport:
    """Compute all privilege-escalation and crown-jewel attack paths."""
    nodes, edges, admin_targets, crown_jewels = build_attack_graph(env)
    adj: dict[str, list[AttackEdge]] = defaultdict(list)
    for edge in edges:
        adj[edge.source].append(edge)

    targets = admin_targets | crown_jewels
    entry_principals = [
        name
        for name, p in env.principals.items()
        if p.principal_type in ("user", "role") and name not in admin_targets
    ]
    if source_principal:
        entry_principals = [p for p in entry_principals if p == source_principal]

    discovered_paths: list[AttackPath] = []
    blast_radius: dict[str, set[str]] = defaultdict(set)

    def dfs(current: str, start: str, visited: set[str], trail: list[AttackEdge]) -> None:
        if trail and current in targets:
            blast_radius[start].add(current)
            score, sev = _score_path(trail, current, admin_targets)
            chain_str = " -> ".join([start] + [e.target for e in trail])
            discovered_paths.append(
                AttackPath(
                    source=start,
                    target=current,
                    edges=list(trail),
                    hop_count=len(trail),
                    risk_score=score,
                    severity=sev,
                    summary=chain_str,
                )
            )
            # Once an admin target is reached, only traverse direct data-access edges to crown jewels
            if current == EFFECTIVE_ADMIN_NODE:
                return

        if len(trail) >= max_depth:
            return

        for edge in adj.get(current, []):
            if edge.target in visited:
                continue
            if current in admin_targets and edge.target not in crown_jewels:
                continue
            visited.add(edge.target)
            trail.append(edge)
            dfs(edge.target, start, visited, trail)
            trail.pop()
            visited.remove(edge.target)

    for entry in sorted(entry_principals):
        dfs(entry, entry, {entry}, [])

    discovered_paths.sort(key=lambda p: (-p.risk_score, p.hop_count, p.source, p.target))

    return AttackGraphReport(
        nodes=nodes,
        admin_targets=sorted(admin_targets),
        crown_jewels=sorted(crown_jewels),
        edges=edges,
        paths=discovered_paths,
        blast_radius={k: sorted(v) for k, v in sorted(blast_radius.items())},
    )
