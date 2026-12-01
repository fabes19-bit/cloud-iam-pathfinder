"""Phase 3 tests: Gemini Interactions API contract, structured output, and closed-loop verification."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from cloud_iam_pathfinder.ai import (
    ALLOWED_GEMINI_MODELS,
    GeminiIAMAnalyst,
    PolicyRemediationPlan,
    remediate_with_verification,
    verify_remediation_plan,
)
from cloud_iam_pathfinder.parser import load_environment

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"


class _FakeInteractionsResource:
    def __init__(self, responses: list[dict]) -> None:
        self.calls: list[dict] = []
        self._responses = responses

    def create(self, **kwargs):
        self.calls.append(kwargs)
        idx = min(len(self.calls) - 1, len(self._responses) - 1)
        payload = json.dumps(self._responses[idx])
        return SimpleNamespace(id=f"inter_{len(self.calls)}", output_text=payload)


class _FakeGenAIClient:
    def __init__(self, responses: list[dict]) -> None:
        self._interactions = _FakeInteractionsResource(responses)

    @property
    def interactions(self):
        return self._interactions


def test_rejects_deprecated_gemini_models() -> None:
    with pytest.raises(ValueError, match="Unsupported model"):
        GeminiIAMAnalyst(model="gemini-1.5-pro", client=_FakeGenAIClient([]))
    assert "gemini-4-hydrogen" in ALLOWED_GEMINI_MODELS
    assert "gemini-4-carbon" in ALLOWED_GEMINI_MODELS


def test_closed_loop_verification_breaks_escalation_path() -> None:
    env = load_environment(EXAMPLES_DIR / "vulnerable_env.json")

    # First pass leaves iam:PassRole on *; second pass scopes strictly to s3:GetObject on specific bucket
    weak_plan = {
        "target_principal": "ci-deployer-role",
        "target_policy_name": "CILambdaBuilderPolicy",
        "risk_summary": "Broad PassRole + Lambda allows admin escalation.",
        "attack_narratives": [],
        "rewritten_statements": [
            {
                "Sid": "StillTooBroad",
                "Effect": "Allow",
                "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
                "Resource": ["*"],
            }
        ],
        "rationale": "Attempt 1",
        "removed_permissions": ["s3:GetObject"],
    }
    strict_plan = {
        "target_principal": "ci-deployer-role",
        "target_policy_name": "CILambdaBuilderPolicy",
        "risk_summary": "Removed iam:PassRole and Lambda creation; scoped to deployment artifact bucket.",
        "attack_narratives": [
            {
                "path_summary": "ci-deployer-role -> prod-admin-role",
                "attacker_narrative": "PassRole + CreateFunction executes code under prod-admin-role.",
                "mitre_techniques": ["T1548"],
                "preconditions": ["Broad Resource=*"],
            }
        ],
        "rewritten_statements": [
            {
                "Sid": "ScopedArtifactRead",
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": ["arn:aws:s3:::acme-deploy-artifacts/*"],
            }
        ],
        "rationale": "Deployer only needs to fetch build artifacts, not create Lambda functions with admin roles.",
        "removed_permissions": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
    }

    fake_client = _FakeGenAIClient([weak_plan, strict_plan])
    analyst = GeminiIAMAnalyst(model="gemini-4-carbon", client=fake_client)

    plan, verification = remediate_with_verification(
        env=env,
        principal_name="ci-deployer-role",
        policy_name="CILambdaBuilderPolicy",
        workload_intent="Read deployment artifacts from acme-deploy-artifacts bucket",
        analyst=analyst,
        max_attempts=2,
    )

    # Verify Interactions API contract (no legacy generateContent or temperature params)
    assert len(fake_client.interactions.calls) == 2
    first_call = fake_client.interactions.calls[0]
    second_call = fake_client.interactions.calls[1]
    assert first_call["model"] == "gemini-4-carbon"
    assert first_call["response_format"]["mime_type"] == "application/json"
    assert "temperature" not in first_call["generation_config"]
    assert second_call["previous_interaction_id"] == "inter_1"

    # Verify closed-loop graph verification eliminated all escalation paths
    assert plan.target_policy_name == "CILambdaBuilderPolicy"
    assert verification.before_path_count > 0
    assert verification.after_path_count == 0
    assert verification.verified_mitigated is True
    assert "-        \"iam:PassRole\"," in verification.unified_diff


def test_direct_verify_remediation_plan() -> None:
    env = load_environment(EXAMPLES_DIR / "vulnerable_env.json")
    plan = PolicyRemediationPlan(
        target_principal="dev-contractor",
        target_policy_name="AssumeDeployerPolicy",
        risk_summary="Removed unconditioned sts:AssumeRole.",
        rewritten_statements=[
            {
                "Sid": "ListBucketsOnly",
                "Effect": "Allow",
                "Action": ["s3:ListAllMyBuckets"],
                "Resource": ["*"],
            }
        ],
        rationale="Contractor only needs bucket listing.",
        removed_permissions=["sts:AssumeRole"],
    )
    result = verify_remediation_plan(env, plan)
    assert result.before_path_count > 0
    assert result.after_path_count == 0
    assert result.verified_mitigated is True
