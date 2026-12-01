"""Gemini Interactions API client for security analysis and least-privilege IAM rewriting."""

from __future__ import annotations

import json
import os
from typing import Any, Optional, Protocol

from google import genai

from cloud_iam_pathfinder.ai.schemas import PolicyRemediationPlan, VerificationResult
from cloud_iam_pathfinder.ai.verifier import verify_remediation_plan
from cloud_iam_pathfinder.analyzer import analyze_static_misconfigurations
from cloud_iam_pathfinder.graph import analyze_attack_paths
from cloud_iam_pathfinder.models import EnvironmentModel

ALLOWED_GEMINI_MODELS = (
    "gemini-4-hydrogen",
    "gemini-4-carbon",
    "gemini-4-neon",
    "gemini-4-argon",
    "gemini-3.5-flash-lite",
)

_SYSTEM_INSTRUCTION = (
    "You are a principal cloud security architect specializing in AWS IAM least-privilege engineering. "
    "Analyze the provided IAM policy, static security findings, and privilege-escalation attack paths. "
    "Rewrite the target IAM policy into a strict least-privilege policy that satisfies the stated workload intent "
    "while eliminating all privilege-escalation primitives (never leave '*:*', broad 'iam:PassRole' on '*', "
    "self-service IAM policy mutation, or unconditioned broad 'sts:AssumeRole'). "
    "Return valid JSON matching the requested schema."
)


class InteractionsClientProtocol(Protocol):
    """Minimal protocol for `google.genai.Client` enabling deterministic testing."""

    @property
    def interactions(self) -> Any: ...


def _build_remediation_prompt(
    env: EnvironmentModel,
    principal_name: str,
    policy_name: str,
    workload_intent: str,
) -> str:
    findings = [
        f.model_dump(mode="json")
        for f in analyze_static_misconfigurations(env)
        if f.principal_name == principal_name or f.policy_name == policy_name
    ]
    graph = analyze_attack_paths(env, source_principal=principal_name)
    effective_policies = [
        {
            "name": d.name,
            "arn": d.arn,
            "statements": [s.model_dump(mode="json") for s in d.statements],
        }
        for d in env.get_effective_policies(principal_name)
    ]

    context_payload = {
        "account_id": env.account_id,
        "target_principal": principal_name,
        "target_policy_name": policy_name,
        "workload_intent": workload_intent,
        "effective_policies": effective_policies,
        "static_findings": findings,
        "attack_paths": [
            {
                "summary": p.summary,
                "risk_score": p.risk_score,
                "edges": [
                    {
                        "technique_id": e.technique_id,
                        "required_actions": e.required_actions,
                        "mitre_id": e.mitre_id,
                        "notes": e.condition_notes,
                    }
                    for e in p.edges
                ],
            }
            for p in graph.paths[:10]
        ],
        "known_resources": [
            {"name": r.name, "type": r.resource_type, "arn": r.arn}
            for r in env.resources.values()
        ],
    }
    return (
        "Analyze and remediate the target IAM policy below so it fulfills the workload intent "
        "with strict least-privilege and breaks every listed attack path.\n\n"
        f"{json.dumps(context_payload, indent=2)}"
    )


class GeminiIAMAnalyst:
    """Interfaces with Google Gemini Interactions API (`google-genai` >= 3.5.0)."""

    def __init__(
        self,
        model: str = "gemini-4-hydrogen",
        thinking_level: str = "medium",
        client: Optional[InteractionsClientProtocol] = None,
    ) -> None:
        if model not in ALLOWED_GEMINI_MODELS:
            raise ValueError(
                f"Unsupported model '{model}'. Choose one of: {', '.join(ALLOWED_GEMINI_MODELS)}"
            )
        self.model = model
        self.thinking_level = thinking_level
        if client is not None:
            self.client = client
        else:
            if not (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")):
                raise RuntimeError(
                    "GEMINI_API_KEY environment variable is required for live Gemini API remediation."
                )
            self.client = genai.Client()

    def generate_remediation(
        self,
        env: EnvironmentModel,
        principal_name: str,
        policy_name: str,
        workload_intent: str,
        previous_interaction_id: Optional[str] = None,
        followup_feedback: Optional[str] = None,
    ) -> tuple[PolicyRemediationPlan, Optional[str]]:
        """Call `client.interactions.create` with structured JSON output."""
        prompt = (
            followup_feedback
            if previous_interaction_id and followup_feedback
            else _build_remediation_prompt(env, principal_name, policy_name, workload_intent)
        )

        gen_config: dict[str, Any] = {"max_output_tokens": 32768}
        if self.model != "gemini-3.5-flash-lite":
            gen_config["thinking_level"] = self.thinking_level

        kwargs: dict[str, Any] = {
            "model": self.model,
            "input": prompt,
            "system_instruction": _SYSTEM_INSTRUCTION,
            "generation_config": gen_config,
            "response_format": {
                "type": "text",
                "mime_type": "application/json",
                "schema": PolicyRemediationPlan.model_json_schema(),
            },
        }
        if previous_interaction_id:
            kwargs["previous_interaction_id"] = previous_interaction_id

        interaction = self.client.interactions.create(**kwargs)
        plan = PolicyRemediationPlan.model_validate_json(interaction.output_text)
        return plan, getattr(interaction, "id", None)


def remediate_with_verification(
    env: EnvironmentModel,
    principal_name: str,
    policy_name: str,
    workload_intent: str,
    analyst: GeminiIAMAnalyst,
    max_attempts: int = 2,
) -> tuple[PolicyRemediationPlan, VerificationResult]:
    """Generate a least-privilege policy and iterate via stateful follow-up if paths remain."""
    plan, interaction_id = analyst.generate_remediation(
        env=env,
        principal_name=principal_name,
        policy_name=policy_name,
        workload_intent=workload_intent,
    )
    verification = verify_remediation_plan(env, plan)

    attempt = 1
    while not verification.verified_mitigated and attempt < max_attempts and interaction_id:
        feedback = (
            "Closed-loop graph verification failed. The rewritten policy still leaves "
            f"{verification.after_path_count} attack path(s): {verification.remaining_paths}. "
            "Tighten the policy statements to eliminate all remaining escalation edges."
        )
        plan, interaction_id = analyst.generate_remediation(
            env=env,
            principal_name=principal_name,
            policy_name=policy_name,
            workload_intent=workload_intent,
            previous_interaction_id=interaction_id,
            followup_feedback=feedback,
        )
        verification = verify_remediation_plan(env, plan)
        attempt += 1

    return plan, verification
