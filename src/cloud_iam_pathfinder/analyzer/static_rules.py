"""Deterministic static security rules for AWS IAM policies and trust relationships."""

from __future__ import annotations

import fnmatch
from cloud_iam_pathfinder.models import (
    EnvironmentModel,
    Finding,
    PolicyDocument,
    Severity,
)

PRIVILEGE_ESCALATION_ACTIONS = {
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:addusertogroup",
}

SENSITIVE_DATA_ACTIONS = {
    "s3:*",
    "s3:getobject",
    "kms:decrypt",
    "kms:*",
    "secretsmanager:getsecretvalue",
    "secretsmanager:*",
    "ssm:getparameter",
    "ssm:getparameters",
}


def action_matches(granted_pattern: str, target_action: str) -> bool:
    """Check whether an IAM action pattern (supporting `*` / `?`) covers a target action."""
    return fnmatch.fnmatch(target_action.lower(), granted_pattern.lower())


def is_wildcard_resource(resources: list[str]) -> bool:
    """Return True if a statement targets `*` or un-scoped wildcard ARN prefixes."""
    for r in resources:
        if r == "*" or r.endswith(":*") or ":::*" in r:
            return True
    return False


def has_strong_trust_condition(conditions: dict) -> bool:
    """Check if a trust policy enforces MFA, ExternalId, or OrgID constraints."""
    if not conditions:
        return False
    serialized = str(conditions).lower()
    return any(
        key in serialized
        for key in (
            "aws:multifactorauthpresent",
            "sts:externalid",
            "aws:principalorgid",
            "aws:sourcearn",
            "aws:sourceaccount",
        )
    )


def _evaluate_policy_statements(
    doc: PolicyDocument,
    principal_name: str | None,
    findings: list[Finding],
) -> None:
    for stmt in doc.statements:
        if stmt.effect.lower() != "allow":
            continue

        actions_lower = [a.lower() for a in stmt.actions]
        wildcard_res = is_wildcard_resource(stmt.resources)

        if any(a in ("*", "*:*") for a in actions_lower) and "*" in stmt.resources:
            findings.append(
                Finding(
                    rule_id="IAM-001",
                    title="Full Administrator Wildcard Policy",
                    severity=Severity.CRITICAL,
                    principal_name=principal_name,
                    policy_name=doc.name,
                    statement_sid=stmt.sid,
                    description="Policy grants unrestricted `*` actions on `*` resources.",
                    evidence=f"Action={stmt.actions}, Resource={stmt.resources}",
                    remediation_hint="Replace wildcard actions and resources with scoped service-specific actions and exact ARNs.",
                    source_file=doc.source_file,
                )
            )
            continue

        if stmt.not_actions:
            findings.append(
                Finding(
                    rule_id="IAM-002",
                    title="Allow Statement Uses NotAction",
                    severity=Severity.HIGH,
                    principal_name=principal_name,
                    policy_name=doc.name,
                    statement_sid=stmt.sid,
                    description="`Effect: Allow` combined with `NotAction` grants every AWS action except the excluded list.",
                    evidence=f"NotAction={stmt.not_actions}, Resource={stmt.resources}",
                    remediation_hint="Convert `NotAction` allowlists into explicit `Action` grants.",
                    source_file=doc.source_file,
                )
            )

        if any(action_matches(a, "iam:PassRole") for a in stmt.actions) and wildcard_res:
            findings.append(
                Finding(
                    rule_id="IAM-004",
                    title="Unrestricted iam:PassRole on Broad Resources",
                    severity=Severity.HIGH,
                    principal_name=principal_name,
                    policy_name=doc.name,
                    statement_sid=stmt.sid,
                    description="Principal can pass arbitrary or broad IAM roles to compute services.",
                    evidence=f"Action={stmt.actions}, Resource={stmt.resources}",
                    remediation_hint="Scope `iam:PassRole` to specific role ARNs and add an `iam:PassedToService` condition.",
                    source_file=doc.source_file,
                )
            )

        matched_privesc = [
            priv
            for priv in sorted(PRIVILEGE_ESCALATION_ACTIONS)
            if any(action_matches(a, priv) for a in stmt.actions)
        ]
        if matched_privesc:
            findings.append(
                Finding(
                    rule_id="IAM-005",
                    title="Privilege-Escalation Capable IAM Permission",
                    severity=Severity.HIGH,
                    principal_name=principal_name,
                    policy_name=doc.name,
                    statement_sid=stmt.sid,
                    description=(
                        "Policy grants IAM mutation actions that can modify policies, trust relationships, "
                        "or credentials to escalate privileges."
                    ),
                    evidence=f"Matched={matched_privesc}, Resource={stmt.resources}",
                    remediation_hint="Remove self-service IAM policy mutation permissions or constrain with permission boundaries.",
                    source_file=doc.source_file,
                )
            )

        matched_data = [
            act
            for act in sorted(SENSITIVE_DATA_ACTIONS)
            if any(action_matches(a, act) for a in stmt.actions)
        ]
        if matched_data and wildcard_res:
            findings.append(
                Finding(
                    rule_id="IAM-006",
                    title="Broad Sensitive Data or Key Access",
                    severity=Severity.MEDIUM,
                    principal_name=principal_name,
                    policy_name=doc.name,
                    statement_sid=stmt.sid,
                    description="Policy permits broad read/decrypt actions over wildcard resources.",
                    evidence=f"Matched={matched_data}, Resource={stmt.resources}",
                    remediation_hint="Restrict resource ARNs to specific buckets, keys, or secret prefixes.",
                    source_file=doc.source_file,
                )
            )


def _evaluate_trust_policy(
    doc: PolicyDocument,
    role_name: str,
    findings: list[Finding],
) -> None:
    for stmt in doc.statements:
        if stmt.effect.lower() != "allow":
            continue
        has_wildcard_principal = any(
            p == "*" or p.endswith(":root") for p in stmt.principals
        )
        if has_wildcard_principal and not has_strong_trust_condition(stmt.conditions):
            sev = Severity.CRITICAL if "*" in stmt.principals else Severity.HIGH
            findings.append(
                Finding(
                    rule_id="IAM-003",
                    title="Unconditioned Broad AssumeRole Trust Policy",
                    severity=sev,
                    principal_name=role_name,
                    policy_name=doc.name,
                    statement_sid=stmt.sid,
                    description=(
                        f"Role `{role_name}` allows assumption by broad principals ({stmt.principals}) "
                        "without MFA, ExternalId, or OrgID conditions."
                    ),
                    evidence=f"Principal={stmt.principals}, Condition={stmt.conditions}",
                    remediation_hint="Restrict `Principal` to explicit role/user ARNs and enforce `aws:MultiFactorAuthPresent` or `sts:ExternalId`.",
                    source_file=doc.source_file,
                )
            )


def analyze_static_misconfigurations(env: EnvironmentModel) -> list[Finding]:
    """Run deterministic static IAM security checks across the EnvironmentModel."""
    findings: list[Finding] = []
    seen_keys: set[tuple[str, str | None, str, str | None]] = set()

    for principal_name, principal in env.principals.items():
        if principal.principal_type == "group":
            continue

        for attached in principal.attached_policies:
            if "administratoraccess" in attached.lower() and not principal.is_admin_target:
                key = ("IAM-001", principal_name, attached, None)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(
                        Finding(
                            rule_id="IAM-001",
                            title="Managed AdministratorAccess Attached",
                            severity=Severity.CRITICAL,
                            principal_name=principal_name,
                            policy_name=attached,
                            description=f"Principal `{principal_name}` has AdministratorAccess attached.",
                            evidence=f"attached_policy={attached}",
                            remediation_hint="Detach AdministratorAccess and assign role-specific least-privilege policies.",
                        )
                    )

        for doc in env.get_effective_policies(principal_name):
            local_findings: list[Finding] = []
            _evaluate_policy_statements(doc, principal_name, local_findings)
            for f in local_findings:
                key = (f.rule_id, f.principal_name, f.policy_name, f.statement_sid)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(f)

        if principal.trust_policy:
            local_trust: list[Finding] = []
            _evaluate_trust_policy(principal.trust_policy, principal_name, local_trust)
            for f in local_trust:
                key = (f.rule_id, f.principal_name, f.policy_name, f.statement_sid)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(f)

    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.principal_name or ""))
    return findings
