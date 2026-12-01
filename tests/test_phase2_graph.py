"""Phase 2 tests: Privilege-escalation graph construction, path solving, and Mermaid export."""

from pathlib import Path

from cloud_iam_pathfinder.graph import analyze_attack_paths, render_mermaid
from cloud_iam_pathfinder.parser import load_environment
from cloud_iam_pathfinder.parser.iam_json import parse_iam_json_data

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"


def test_multihop_escalation_chain_discovered() -> None:
    env = load_environment(EXAMPLES_DIR / "vulnerable_env.json")
    report = analyze_attack_paths(env)

    summaries = [p.summary for p in report.paths]
    # Multi-hop: dev-contractor -> ci-deployer-role -> prod-admin-role -> crown jewel
    assert "dev-contractor -> ci-deployer-role -> prod-admin-role" in summaries
    assert "dev-contractor -> ci-deployer-role -> prod-admin-role -> resource:customer-pii-bucket" in summaries
    # Direct IAM mutation path for support-analyst
    assert "support-analyst -> target:EFFECTIVE_ADMIN" in summaries
    # Scoped readonly-auditor has no admin escalation path
    assert not any(
        p.source == "readonly-auditor" and p.target in report.admin_targets
        for p in report.paths
    )


def test_explicit_deny_blocks_escalation_edge() -> None:
    env = parse_iam_json_data(
        {
            "policies": [
                {
                    "name": "DevWithDeny",
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"},
                            {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": "*"},
                        ],
                    },
                },
                {
                    "name": "AdministratorAccess",
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                    },
                },
            ],
            "users": [{"name": "blocked-dev", "attached_policies": ["DevWithDeny"]}],
            "roles": [
                {
                    "name": "admin-role",
                    "is_admin_target": True,
                    "attached_policies": ["AdministratorAccess"],
                    "trust_policy": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}
                        ],
                    },
                }
            ],
        }
    )
    report = analyze_attack_paths(env)
    assert len(report.paths) == 0


def test_mermaid_export_contains_attack_edges() -> None:
    env = load_environment(EXAMPLES_DIR / "vulnerable_env.json")
    report = analyze_attack_paths(env, source_principal="dev-contractor")
    diagram = render_mermaid(report)

    assert "flowchart LR" in diagram
    assert "STS-ASSUME-ROLE" in diagram
    assert "PASSROLE-LAMBDA" in diagram
    assert "prod_admin_role" in diagram
