"""Constructs a directed IAM attack graph from an EnvironmentModel."""

from __future__ import annotations

import fnmatch
from cloud_iam_pathfinder.analyzer.static_rules import action_matches, has_strong_trust_condition
from cloud_iam_pathfinder.models import EnvironmentModel, Principal, Severity
from cloud_iam_pathfinder.graph.escalation_catalog import AttackEdge, EFFECTIVE_ADMIN_NODE


def _resource_matches(granted_resources: list[str], target_arn: str) -> bool:
    return any(fnmatch.fnmatch(target_arn.lower(), r.lower()) for r in granted_resources)


def principal_allows_action(
    env: EnvironmentModel,
    principal_name: str,
    action: str,
    target_arn: str = "*",
) -> bool:
    """Evaluate whether a principal is allowed `action` on `target_arn`, respecting explicit Deny."""
    docs = env.get_effective_policies(principal_name)
    allowed = False
    for doc in docs:
        for stmt in doc.statements:
            res_match = _resource_matches(stmt.resources, target_arn) if stmt.resources else False
            if not res_match:
                continue

            if stmt.actions:
                act_match = any(action_matches(pat, action) for pat in stmt.actions)
            elif stmt.not_actions:
                act_match = not any(action_matches(pat, action) for pat in stmt.not_actions)
            else:
                act_match = False

            if not act_match:
                continue
            if stmt.effect.lower() == "deny":
                return False
            if stmt.effect.lower() == "allow":
                allowed = True
    return allowed


def _is_full_admin_principal(env: EnvironmentModel, principal: Principal) -> bool:
    if principal.is_admin_target:
        return True
    if any("administratoraccess" in p.lower() for p in principal.attached_policies):
        return True
    for doc in env.get_effective_policies(principal.name):
        for stmt in doc.statements:
            if stmt.effect.lower() == "allow" and any(a in ("*", "*:*") for a in stmt.actions) and "*" in stmt.resources:
                return True
    return False


def _role_trusts_principal(role: Principal, caller: Principal, account_id: str) -> tuple[bool, str]:
    """Check whether `role` trust policy allows `caller` to assume it."""
    if not role.trust_policy:
        return False, ""
    caller_arn = caller.arn or f"arn:aws:iam::{account_id}:{caller.principal_type}/{caller.name}"
    account_root = f"arn:aws:iam::{account_id}:root"

    for stmt in role.trust_policy.statements:
        if stmt.effect.lower() != "allow":
            continue
        if not any(action_matches(a, "sts:AssumeRole") for a in stmt.actions):
            continue
        for trusted in stmt.principals:
            if trusted == "*" or trusted == account_root or trusted == caller_arn or fnmatch.fnmatch(caller_arn, trusted):
                if has_strong_trust_condition(stmt.conditions):
                    return True, "Trust policy has MFA/ExternalId/Org condition"
                return True, "Unconditioned broad trust relationship"
    return False, ""


def _role_trusts_service(role: Principal, service_principal: str) -> bool:
    if not role.trust_policy:
        return False
    for stmt in role.trust_policy.statements:
        if stmt.effect.lower() != "allow":
            continue
        if any(p.lower() == service_principal.lower() for p in stmt.principals):
            return True
    return False


def build_attack_graph(
    env: EnvironmentModel,
) -> tuple[list[str], list[AttackEdge], set[str], set[str]]:
    """Build directed attack-path edges across principals, admin targets, and crown jewels."""
    edges: list[AttackEdge] = []
    admin_targets: set[str] = set()
    crown_jewels: set[str] = set()
    nodes: set[str] = set()

    active_principals = [
        p for p in env.principals.values() if p.principal_type in ("user", "role")
    ]

    for p in active_principals:
        nodes.add(p.name)
        if _is_full_admin_principal(env, p):
            admin_targets.add(p.name)

    for res_name in env.resources:
        res_node = f"resource:{res_name}"
        nodes.add(res_node)
        crown_jewels.add(res_node)

    for src in active_principals:
        # 1. Direct self-privilege-escalation IAM mutation actions
        self_privesc_checks = [
            ("IAM-CREATE-POLICY-VERSION", "Create New Default Policy Version", ["iam:CreatePolicyVersion"], "T1098.001"),
            ("IAM-SET-DEFAULT-POLICY", "Activate Privileged Policy Version", ["iam:SetDefaultPolicyVersion"], "T1098.001"),
            ("IAM-ATTACH-POLICY", "Attach Admin Policy to Principal", ["iam:AttachUserPolicy", "iam:AttachRolePolicy"], "T1098.003"),
            ("IAM-PUT-INLINE-POLICY", "Inject Inline Admin Policy", ["iam:PutUserPolicy", "iam:PutRolePolicy"], "T1098.003"),
        ]
        for tech_id, tech_name, actions, mitre_id in self_privesc_checks:
            matched = [a for a in actions if principal_allows_action(env, src.name, a, "*")]
            if matched:
                nodes.add(EFFECTIVE_ADMIN_NODE)
                admin_targets.add(EFFECTIVE_ADMIN_NODE)
                edges.append(
                    AttackEdge(
                        source=src.name,
                        target=EFFECTIVE_ADMIN_NODE,
                        technique_id=tech_id,
                        technique_name=tech_name,
                        required_actions=matched,
                        mitre_id=mitre_id,
                        severity=Severity.CRITICAL,
                        condition_notes="Direct IAM policy mutation allows granting AdministratorAccess.",
                    )
                )

        # 2. Principal-to-role / principal-to-user escalation edges
        for dst in active_principals:
            if src.name == dst.name:
                continue
            dst_arn = dst.arn or f"arn:aws:iam::{env.account_id}:{dst.principal_type}/{dst.name}"

            if dst.principal_type == "role":
                # Edge A: sts:AssumeRole
                trusted, trust_note = _role_trusts_principal(dst, src, env.account_id)
                if trusted and principal_allows_action(env, src.name, "sts:AssumeRole", dst_arn):
                    edges.append(
                        AttackEdge(
                            source=src.name,
                            target=dst.name,
                            technique_id="STS-ASSUME-ROLE",
                            technique_name=f"Assume Role {dst.name}",
                            required_actions=["sts:AssumeRole"],
                            mitre_id="T1078.004",
                            severity=Severity.HIGH if "Unconditioned" in trust_note else Severity.MEDIUM,
                            condition_notes=trust_note,
                        )
                    )

                # Edge B: iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction
                if (
                    _role_trusts_service(dst, "lambda.amazonaws.com")
                    and principal_allows_action(env, src.name, "iam:PassRole", dst_arn)
                    and principal_allows_action(env, src.name, "lambda:CreateFunction", "*")
                    and principal_allows_action(env, src.name, "lambda:InvokeFunction", "*")
                ):
                    edges.append(
                        AttackEdge(
                            source=src.name,
                            target=dst.name,
                            technique_id="PASSROLE-LAMBDA",
                            technique_name=f"PassRole + Lambda Execution ({dst.name})",
                            required_actions=["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
                            mitre_id="T1548",
                            severity=Severity.CRITICAL,
                            condition_notes=f"{dst.name} trusts lambda.amazonaws.com and can be executed via new Lambda function.",
                        )
                    )

                # Edge C: iam:PassRole + ec2:RunInstances
                if (
                    _role_trusts_service(dst, "ec2.amazonaws.com")
                    and principal_allows_action(env, src.name, "iam:PassRole", dst_arn)
                    and principal_allows_action(env, src.name, "ec2:RunInstances", "*")
                ):
                    edges.append(
                        AttackEdge(
                            source=src.name,
                            target=dst.name,
                            technique_id="PASSROLE-EC2",
                            technique_name=f"PassRole + EC2 Instance Profile ({dst.name})",
                            required_actions=["iam:PassRole", "ec2:RunInstances"],
                            mitre_id="T1548",
                            severity=Severity.CRITICAL,
                            condition_notes=f"{dst.name} trusts ec2.amazonaws.com and can be attached to an EC2 instance.",
                        )
                    )

                # Edge D: iam:UpdateAssumeRolePolicy
                if principal_allows_action(env, src.name, "iam:UpdateAssumeRolePolicy", dst_arn):
                    edges.append(
                        AttackEdge(
                            source=src.name,
                            target=dst.name,
                            technique_id="IAM-TRUST-HIJACK",
                            technique_name=f"Hijack Role Trust Policy ({dst.name})",
                            required_actions=["iam:UpdateAssumeRolePolicy"],
                            mitre_id="T1098",
                            severity=Severity.CRITICAL,
                            condition_notes=f"{src.name} can rewrite trust policy of {dst.name}.",
                        )
                    )

            elif dst.principal_type == "user":
                # Edge E: iam:CreateAccessKey
                if principal_allows_action(env, src.name, "iam:CreateAccessKey", dst_arn):
                    edges.append(
                        AttackEdge(
                            source=src.name,
                            target=dst.name,
                            technique_id="IAM-CREATE-ACCESS-KEY",
                            technique_name=f"Create Access Key for {dst.name}",
                            required_actions=["iam:CreateAccessKey"],
                            mitre_id="T1098.001",
                            severity=Severity.CRITICAL,
                            condition_notes=f"{src.name} can mint programmatic credentials for {dst.name}.",
                        )
                    )

        # 3. Principal-to-crown-jewel resource access
        for res_name, res in env.resources.items():
            res_node = f"resource:{res_name}"
            action_needed = {
                "s3": "s3:GetObject",
                "kms": "kms:Decrypt",
                "secretsmanager": "secretsmanager:GetSecretValue",
            }.get(res.resource_type.lower(), "s3:GetObject")

            target_arn = f"{res.arn}/*" if res.resource_type.lower() == "s3" else res.arn
            if _is_full_admin_principal(env, src) or principal_allows_action(env, src.name, action_needed, target_arn):
                edges.append(
                    AttackEdge(
                        source=src.name,
                        target=res_node,
                        technique_id="DATA-ACCESS",
                        technique_name=f"Access Sensitive Resource ({res_name})",
                        required_actions=[action_needed],
                        mitre_id="T1530",
                        severity=res.sensitivity,
                        condition_notes=f"Can execute {action_needed} against {res.arn}",
                    )
                )

    return sorted(nodes), edges, admin_targets, crown_jewels
