"""Maps static IAM findings and attack paths to CIS AWS, NIST 800-53, and MITRE ATT&CK."""

from __future__ import annotations

from pydantic import BaseModel, Field

from cloud_iam_pathfinder.graph.escalation_catalog import AttackGraphReport
from cloud_iam_pathfinder.models import Finding, Severity


class ComplianceControl(BaseModel):
    """Reference to an industry security control or framework benchmark."""

    framework: str
    control_id: str
    title: str


class EnrichedFinding(BaseModel):
    """A static finding enriched with mapped compliance controls."""

    finding: Finding
    controls: list[ComplianceControl] = Field(default_factory=list)


class ComplianceReport(BaseModel):
    """Aggregated compliance posture and severity counts."""

    total_findings: int
    total_attack_paths: int
    max_severity: Severity
    severity_counts: dict[str, int]
    enriched_findings: list[EnrichedFinding]
    violated_controls: list[ComplianceControl]


_RULE_CONTROL_MAP: dict[str, list[ComplianceControl]] = {
    "IAM-001": [
        ComplianceControl(
            framework="CIS AWS v3.0",
            control_id="1.16",
            title="Ensure IAM policies that allow full '*:*' administrative privileges are not attached",
        ),
        ComplianceControl(
            framework="NIST 800-53 Rev.5",
            control_id="AC-6",
            title="Least Privilege",
        ),
        ComplianceControl(
            framework="MITRE ATT&CK Cloud",
            control_id="T1078.004",
            title="Valid Accounts: Cloud Accounts",
        ),
    ],
    "IAM-002": [
        ComplianceControl(
            framework="CIS AWS v3.0",
            control_id="1.16",
            title="Avoid overly permissive NotAction allowlists",
        ),
        ComplianceControl(
            framework="NIST 800-53 Rev.5",
            control_id="AC-3",
            title="Access Enforcement",
        ),
    ],
    "IAM-003": [
        ComplianceControl(
            framework="CIS AWS v3.0",
            control_id="1.10",
            title="Ensure MFA / strict conditions are enforced on privileged role assumption",
        ),
        ComplianceControl(
            framework="NIST 800-53 Rev.5",
            control_id="IA-2",
            title="Identification and Authentication",
        ),
        ComplianceControl(
            framework="MITRE ATT&CK Cloud",
            control_id="T1078.004",
            title="Valid Accounts: Cloud Accounts",
        ),
    ],
    "IAM-004": [
        ComplianceControl(
            framework="CIS AWS v3.0",
            control_id="1.22",
            title="Ensure iam:PassRole is scoped to approved roles and services",
        ),
        ComplianceControl(
            framework="NIST 800-53 Rev.5",
            control_id="AC-6(5)",
            title="Privileged Accounts",
        ),
        ComplianceControl(
            framework="MITRE ATT&CK Cloud",
            control_id="T1548",
            title="Abuse Elevation Control Mechanism",
        ),
    ],
    "IAM-005": [
        ComplianceControl(
            framework="NIST 800-53 Rev.5",
            control_id="AC-2",
            title="Account Management",
        ),
        ComplianceControl(
            framework="MITRE ATT&CK Cloud",
            control_id="T1098",
            title="Account Manipulation",
        ),
    ],
    "IAM-006": [
        ComplianceControl(
            framework="NIST 800-53 Rev.5",
            control_id="AC-3",
            title="Access Enforcement (Data & Key Scoping)",
        ),
        ComplianceControl(
            framework="MITRE ATT&CK Cloud",
            control_id="T1530",
            title="Data from Cloud Storage",
        ),
    ],
}


def evaluate_compliance(
    findings: list[Finding],
    graph_report: AttackGraphReport,
) -> ComplianceReport:
    """Enrich static findings with CIS/NIST/MITRE controls and compute posture summary."""
    counts = {s.value: 0 for s in Severity}
    enriched: list[EnrichedFinding] = []
    seen_controls: dict[tuple[str, str], ComplianceControl] = {}

    max_sev = Severity.INFO
    for f in findings:
        counts[f.severity.value] += 1
        if f.severity.rank > max_sev.rank:
            max_sev = f.severity
        controls = list(_RULE_CONTROL_MAP.get(f.rule_id, []))
        for c in controls:
            seen_controls[(c.framework, c.control_id)] = c
        enriched.append(EnrichedFinding(finding=f, controls=controls))

    for path in graph_report.paths:
        if path.severity.rank > max_sev.rank:
            max_sev = path.severity

    violated = sorted(seen_controls.values(), key=lambda c: (c.framework, c.control_id))
    return ComplianceReport(
        total_findings=len(findings),
        total_attack_paths=len(graph_report.paths),
        max_severity=max_sev,
        severity_counts=counts,
        enriched_findings=enriched,
        violated_controls=violated,
    )


def exceeds_fail_threshold(
    findings: list[Finding],
    graph_report: AttackGraphReport,
    fail_on: str,
) -> bool:
    """Return True if any static finding or attack path meets/exceeds `fail_on` severity."""
    level = fail_on.lower().strip()
    if level in ("none", "off", ""):
        return False
    threshold = Severity(level)
    if any(f.severity.rank >= threshold.rank for f in findings):
        return True
    if any(p.severity.rank >= threshold.rank for p in graph_report.paths):
        return True
    return False
