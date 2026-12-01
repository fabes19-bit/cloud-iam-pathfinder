"""SARIF 2.1.0 exporter for GitHub Code Scanning and CI/CD pipelines."""

from __future__ import annotations

from typing import Any

from cloud_iam_pathfinder import __version__
from cloud_iam_pathfinder.compliance.mapper import ComplianceReport
from cloud_iam_pathfinder.graph.escalation_catalog import AttackGraphReport
from cloud_iam_pathfinder.models import EnvironmentModel, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SECURITY_SCORE = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def export_sarif(
    env: EnvironmentModel,
    compliance: ComplianceReport,
    graph_report: AttackGraphReport,
) -> dict[str, Any]:
    """Generate a SARIF 2.1.0 dictionary covering static IAM findings and attack paths."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for ef in compliance.enriched_findings:
        f = ef.finding
        if f.rule_id not in rules_by_id:
            control_tags = [f"{c.framework}:{c.control_id}" for c in ef.controls]
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation_hint},
                "properties": {
                    "tags": ["security", "iam", *control_tags],
                    "security-severity": _SECURITY_SCORE[f.severity],
                },
            }

        artifact_uri = f.source_file or (env.source_files[0] if env.source_files else "iam-environment.json")
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {
                    "text": f"[{f.principal_name or 'policy'}:{f.policy_name}] {f.title} — {f.evidence}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri.replace("\\", "/")},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )

    # Also emit multi-hop attack-path results under rule IAM-PATH-001
    if graph_report.paths:
        rules_by_id["IAM-PATH-001"] = {
            "id": "IAM-PATH-001",
            "name": "IAM Privilege-Escalation Attack Path",
            "shortDescription": {"text": "Multi-hop IAM privilege escalation path to admin or crown jewel"},
            "fullDescription": {
                "text": "Graph analysis discovered a multi-hop privilege-escalation or lateral-movement chain."
            },
            "help": {
                "text": "Run `cloud-iam-pathfinder remediate` to generate and verify a least-privilege policy rewrite."
            },
            "properties": {
                "tags": ["security", "iam", "attack-path", "NIST 800-53 Rev.5:AC-6"],
                "security-severity": "9.2",
            },
        }
        default_uri = env.source_files[0].replace("\\", "/") if env.source_files else "iam-environment.json"
        for path in graph_report.paths:
            techs = " -> ".join(f"{e.technique_id}({e.mitre_id})" for e in path.edges)
            results.append(
                {
                    "ruleId": "IAM-PATH-001",
                    "level": _SARIF_LEVEL[path.severity],
                    "message": {
                        "text": f"Attack path (risk {path.risk_score}/100): {path.summary} via {techs}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": default_uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cloud-iam-pathfinder",
                        "version": __version__,
                        "informationUri": "https://github.com/fabes19-bit/cloud-iam-pathfinder",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
