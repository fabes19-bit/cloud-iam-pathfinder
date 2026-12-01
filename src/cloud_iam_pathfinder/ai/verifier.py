"""Closed-loop remediation verifier using Phase 1 static rules and Phase 2 graph solver."""

from __future__ import annotations

import difflib
import json
from cloud_iam_pathfinder.analyzer import analyze_static_misconfigurations
from cloud_iam_pathfinder.graph import analyze_attack_paths
from cloud_iam_pathfinder.models import EnvironmentModel
from cloud_iam_pathfinder.parser.iam_json import parse_policy_dict
from cloud_iam_pathfinder.ai.schemas import PolicyRemediationPlan, VerificationResult


def _find_target_policy(env: EnvironmentModel, principal_name: str, policy_name: str):
    principal = env.principals.get(principal_name)
    if not principal:
        raise ValueError(f"Principal '{principal_name}' not found in environment.")

    for doc in principal.inline_policies:
        if doc.name == policy_name:
            return doc, True
    if policy_name in env.policies:
        return env.policies[policy_name], False
    for doc in env.get_effective_policies(principal_name):
        if doc.name == policy_name:
            return doc, doc in principal.inline_policies
    raise ValueError(f"Policy '{policy_name}' not found for principal '{principal_name}'.")


def verify_remediation_plan(
    env: EnvironmentModel,
    plan: PolicyRemediationPlan,
) -> VerificationResult:
    """Substitute Gemini's rewritten policy into a cloned EnvironmentModel and re-verify."""
    before_findings = [
        f
        for f in analyze_static_misconfigurations(env)
        if f.principal_name == plan.target_principal or f.policy_name == plan.target_policy_name
    ]
    before_graph = analyze_attack_paths(env, source_principal=plan.target_principal)

    original_doc, is_inline = _find_target_policy(
        env, plan.target_principal, plan.target_policy_name
    )
    original_json = json.dumps(
        original_doc.raw or {"Version": original_doc.version, "Statement": []},
        indent=2,
        sort_keys=True,
    )

    new_policy_raw = plan.to_iam_policy_dict()
    new_json = json.dumps(new_policy_raw, indent=2, sort_keys=True)
    new_doc = parse_policy_dict(
        new_policy_raw,
        name=original_doc.name,
        arn=original_doc.arn,
        source_file=original_doc.source_file,
    )

    cloned = env.model_copy(deep=True)
    if is_inline:
        cloned_principal = cloned.principals[plan.target_principal]
        cloned_principal.inline_policies = [
            new_doc if d.name == plan.target_policy_name else d
            for d in cloned_principal.inline_policies
        ]
    else:
        cloned.policies[plan.target_policy_name] = new_doc

    after_findings = [
        f
        for f in analyze_static_misconfigurations(cloned)
        if f.principal_name == plan.target_principal or f.policy_name == plan.target_policy_name
    ]
    after_graph = analyze_attack_paths(cloned, source_principal=plan.target_principal)

    diff_lines = list(
        difflib.unified_diff(
            original_json.splitlines(),
            new_json.splitlines(),
            fromfile=f"a/{plan.target_policy_name}.json",
            tofile=f"b/{plan.target_policy_name}.least_privilege.json",
            lineterm="",
        )
    )

    before_count = len(before_graph.paths)
    after_count = len(after_graph.paths)
    remaining = [p.summary for p in after_graph.paths]

    return VerificationResult(
        principal_name=plan.target_principal,
        policy_name=plan.target_policy_name,
        verified_mitigated=(after_count == 0 and len(after_findings) <= len(before_findings)),
        before_path_count=before_count,
        after_path_count=after_count,
        paths_eliminated=max(0, before_count - after_count),
        before_finding_count=len(before_findings),
        after_finding_count=len(after_findings),
        remaining_paths=remaining,
        unified_diff="\n".join(diff_lines),
    )
