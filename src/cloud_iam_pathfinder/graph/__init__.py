"""Privilege-escalation attack-path graph engine."""

from .escalation_catalog import AttackEdge, AttackGraphReport, AttackPath
from .mermaid import render_mermaid
from .solver import analyze_attack_paths

__all__ = [
    "AttackEdge",
    "AttackPath",
    "AttackGraphReport",
    "analyze_attack_paths",
    "render_mermaid",
]
