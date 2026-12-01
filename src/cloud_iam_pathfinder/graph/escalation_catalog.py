"""Catalog of AWS IAM privilege-escalation edges and graph report models."""

from __future__ import annotations

from pydantic import BaseModel, Field

from cloud_iam_pathfinder.models import Severity


EFFECTIVE_ADMIN_NODE = "target:EFFECTIVE_ADMIN"


class AttackEdge(BaseModel):
    """Directed privilege-escalation or lateral-movement edge between identities/resources."""

    source: str
    target: str
    technique_id: str
    technique_name: str
    required_actions: list[str] = Field(default_factory=list)
    mitre_id: str = "T1078.004"
    severity: Severity = Severity.HIGH
    condition_notes: str = ""


class AttackPath(BaseModel):
    """Multi-hop path from an entry principal to an admin or crown-jewel target."""

    source: str
    target: str
    edges: list[AttackEdge]
    hop_count: int
    risk_score: int
    severity: Severity
    summary: str


class AttackGraphReport(BaseModel):
    """Complete attack graph, discovered escalation paths, and blast radius per principal."""

    nodes: list[str] = Field(default_factory=list)
    admin_targets: list[str] = Field(default_factory=list)
    crown_jewels: list[str] = Field(default_factory=list)
    edges: list[AttackEdge] = Field(default_factory=list)
    paths: list[AttackPath] = Field(default_factory=list)
    blast_radius: dict[str, list[str]] = Field(default_factory=dict)
