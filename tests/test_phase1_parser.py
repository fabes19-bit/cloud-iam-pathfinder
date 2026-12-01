"""Phase 1 tests: IAM JSON & Terraform HCL parsing and static misconfiguration rules."""

from pathlib import Path

from cloud_iam_pathfinder.analyzer import analyze_static_misconfigurations
from cloud_iam_pathfinder.models import Severity
from cloud_iam_pathfinder.parser import load_environment
from cloud_iam_pathfinder.parser.iam_json import parse_iam_json_data
from cloud_iam_pathfinder.parser.terraform_hcl import parse_terraform_hcl

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"


def test_parse_vulnerable_env_json() -> None:
    env = load_environment(EXAMPLES_DIR / "vulnerable_env.json")
    assert env.account_id == "111122223333"
    assert "dev-contractor" in env.principals
    assert "ci-deployer-role" in env.principals
    assert "prod-admin-role" in env.principals
    assert env.principals["prod-admin-role"].is_admin_target is True
    assert "customer-pii-bucket" in env.resources


def test_static_rules_detect_expected_findings() -> None:
    env = load_environment(EXAMPLES_DIR / "vulnerable_env.json")
    findings = analyze_static_misconfigurations(env)

    rule_ids = {(f.rule_id, f.principal_name) for f in findings}
    assert ("IAM-004", "ci-deployer-role") in rule_ids
    assert ("IAM-003", "ci-deployer-role") in rule_ids
    assert ("IAM-002", "support-analyst") in rule_ids
    assert ("IAM-005", "support-analyst") in rule_ids
    # Scoped readonly auditor should have zero findings
    assert not any(f.principal_name == "readonly-auditor" for f in findings)


def test_standalone_policy_json_wrapping() -> None:
    env = parse_iam_json_data(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "Wild", "Effect": "Allow", "Action": "*", "Resource": "*"}
            ],
        },
        source_file="wild.json",
    )
    findings = analyze_static_misconfigurations(env)
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-001"
    assert findings[0].severity == Severity.CRITICAL


def test_terraform_hcl_parsing_and_analysis() -> None:
    tf_text = (EXAMPLES_DIR / "terraform_iam.tf").read_text(encoding="utf-8")
    env = parse_terraform_hcl(tf_text, source_file="terraform_iam.tf")

    assert "tf-intern" in env.principals
    assert "tf-admin-exec" in env.principals
    assert env.principals["tf-admin-exec"].is_admin_target is True
    assert "tf-broad-passrole" in env.principals["tf-intern"].attached_policies

    findings = analyze_static_misconfigurations(env)
    assert any(f.rule_id == "IAM-004" and f.principal_name == "tf-intern" for f in findings)


def test_conditioned_trust_policy_avoids_iam003() -> None:
    env = parse_iam_json_data(
        {
            "roles": [
                {
                    "name": "secure-cross-acct",
                    "trust_policy": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                                "Action": "sts:AssumeRole",
                                "Condition": {"StringEquals": {"sts:ExternalId": "unique-secret-id"}},
                            }
                        ],
                    },
                }
            ]
        }
    )
    findings = analyze_static_misconfigurations(env)
    assert not any(f.rule_id == "IAM-003" for f in findings)
