"""AWS IAM JSON policy and environment snapshot parser."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cloud_iam_pathfinder.models import (
    EnvironmentModel,
    PolicyDocument,
    Principal,
    ResourceNode,
    Severity,
    Statement,
)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _parse_principals(principal_field: Any) -> list[str]:
    if principal_field is None:
        return []
    if isinstance(principal_field, str):
        return [principal_field]
    if isinstance(principal_field, dict):
        result: list[str] = []
        for _, targets in principal_field.items():
            result.extend(_as_list(targets))
        return result
    if isinstance(principal_field, list):
        return [str(p) for p in principal_field]
    return [str(principal_field)]


def parse_policy_dict(
    raw: dict[str, Any],
    name: str,
    arn: str | None = None,
    source_file: str | None = None,
) -> PolicyDocument:
    """Normalize a standard AWS IAM Policy JSON dictionary into a PolicyDocument."""
    raw_statements = raw.get("Statement", [])
    if isinstance(raw_statements, dict):
        raw_statements = [raw_statements]

    statements: list[Statement] = []
    for stmt in raw_statements:
        if not isinstance(stmt, dict):
            continue
        statements.append(
            Statement(
                sid=stmt.get("Sid"),
                effect=stmt.get("Effect", "Allow"),
                actions=_as_list(stmt.get("Action")),
                not_actions=_as_list(stmt.get("NotAction")),
                resources=_as_list(stmt.get("Resource")),
                not_resources=_as_list(stmt.get("NotResource")),
                principals=_parse_principals(stmt.get("Principal")),
                conditions=stmt.get("Condition", {}) if isinstance(stmt.get("Condition"), dict) else {},
            )
        )

    return PolicyDocument(
        name=name,
        arn=arn,
        version=str(raw.get("Version", "2012-10-17")),
        statements=statements,
        source_file=source_file,
        raw=raw,
    )


def parse_iam_json_data(
    data: dict[str, Any],
    source_file: str | None = None,
    env: EnvironmentModel | None = None,
) -> EnvironmentModel:
    """Parse either a standalone IAM policy JSON or a full environment snapshot JSON."""
    model = env or EnvironmentModel()
    if source_file and source_file not in model.source_files:
        model.source_files.append(source_file)

    if "Statement" in data and not any(k in data for k in ("users", "roles", "policies", "groups")):
        policy_name = Path(source_file).stem if source_file else "standalone-policy"
        doc = parse_policy_dict(data, name=policy_name, source_file=source_file)
        model.policies[doc.name] = doc
        principal_name = f"principal:{policy_name}"
        model.principals[principal_name] = Principal(
            name=principal_name,
            principal_type="user",
            attached_policies=[doc.name],
        )
        return model

    if "account_id" in data:
        model.account_id = str(data["account_id"])

    for pol in data.get("policies", []):
        name = pol["name"]
        doc_dict = pol.get("document", pol)
        model.policies[name] = parse_policy_dict(
            doc_dict,
            name=name,
            arn=pol.get("arn"),
            source_file=source_file,
        )

    for group in data.get("groups", []):
        gname = group["name"]
        inline_docs = [
            parse_policy_dict(ip.get("document", ip), name=ip.get("name", f"{gname}-inline"), source_file=source_file)
            for ip in group.get("inline_policies", [])
        ]
        model.principals[gname] = Principal(
            name=gname,
            principal_type="group",
            arn=group.get("arn", f"arn:aws:iam::{model.account_id}:group/{gname}"),
            attached_policies=list(group.get("attached_policies", [])),
            inline_policies=inline_docs,
        )

    for user in data.get("users", []):
        uname = user["name"]
        inline_docs = [
            parse_policy_dict(ip.get("document", ip), name=ip.get("name", f"{uname}-inline"), source_file=source_file)
            for ip in user.get("inline_policies", [])
        ]
        model.principals[uname] = Principal(
            name=uname,
            principal_type="user",
            arn=user.get("arn", f"arn:aws:iam::{model.account_id}:user/{uname}"),
            attached_policies=list(user.get("attached_policies", [])),
            inline_policies=inline_docs,
            groups=list(user.get("groups", [])),
            is_admin_target=bool(user.get("is_admin_target", False)),
            tags=dict(user.get("tags", {})),
        )

    for role in data.get("roles", []):
        rname = role["name"]
        inline_docs = [
            parse_policy_dict(ip.get("document", ip), name=ip.get("name", f"{rname}-inline"), source_file=source_file)
            for ip in role.get("inline_policies", [])
        ]
        trust_raw = role.get("trust_policy") or role.get("assume_role_policy")
        trust_doc = (
            parse_policy_dict(trust_raw, name=f"{rname}-trust", source_file=source_file)
            if isinstance(trust_raw, dict)
            else None
        )
        model.principals[rname] = Principal(
            name=rname,
            principal_type="role",
            arn=role.get("arn", f"arn:aws:iam::{model.account_id}:role/{rname}"),
            attached_policies=list(role.get("attached_policies", [])),
            inline_policies=inline_docs,
            trust_policy=trust_doc,
            is_admin_target=bool(role.get("is_admin_target", False)),
            tags=dict(role.get("tags", {})),
        )

    for res in data.get("resources", []):
        res_name = res["name"]
        res_pol_raw = res.get("resource_policy")
        res_pol = (
            parse_policy_dict(res_pol_raw, name=f"{res_name}-policy", source_file=source_file)
            if isinstance(res_pol_raw, dict)
            else None
        )
        sev_raw = str(res.get("sensitivity", "high")).lower()
        sev = Severity(sev_raw) if sev_raw in {s.value for s in Severity} else Severity.HIGH
        model.resources[res_name] = ResourceNode(
            name=res_name,
            resource_type=res.get("resource_type", "s3"),
            arn=res["arn"],
            sensitivity=sev,
            resource_policy=res_pol,
        )

    return model


def parse_iam_json_file(path: Path, env: EnvironmentModel | None = None) -> EnvironmentModel:
    """Load and parse an IAM JSON file into an EnvironmentModel."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return parse_iam_json_data(data, source_file=str(path), env=env)
