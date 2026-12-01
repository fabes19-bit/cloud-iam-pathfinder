"""Lightweight deterministic Terraform HCL parser for AWS IAM resources."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from cloud_iam_pathfinder.models import EnvironmentModel, PolicyDocument, Principal
from cloud_iam_pathfinder.parser.iam_json import parse_policy_dict


_RESOURCE_HEADER_RE = re.compile(
    r'resource\s+"(aws_iam_[a-z_]+)"\s+"([A-Za-z0-9_-]+)"\s*\{',
    re.MULTILINE,
)
_STRING_ATTR_RE = re.compile(r'^\s*([a-z_]+)\s*=\s*"([^"]+)"', re.MULTILINE)
_REF_ATTR_RE = re.compile(r'^\s*([a-z_]+)\s*=\s*([A-Za-z0-9_.-]+)', re.MULTILINE)
_HEREDOC_RE = re.compile(
    r'([a-z_]+)\s*=\s*<<-?([A-Za-z0-9_]+)\s*\n(.*?)\n\s*\2',
    re.DOTALL,
)
_JSONENCODE_RE = re.compile(r'([a-z_]+)\s*=\s*jsonencode\s*\(', re.DOTALL)


def _extract_balanced_block(text: str, open_brace_idx: int, open_char: str = "{", close_char: str = "}") -> tuple[str, int]:
    """Extract content inside balanced braces/parens starting at open_brace_idx."""
    depth = 0
    in_string = False
    escape = False
    i = open_brace_idx
    while i < len(text):
        ch = text[i]
        if escape:
            escape = False
        elif ch == "\\" and in_string:
            escape = True
        elif ch == '"':
            in_string = not in_string
        elif not in_string:
            if ch == open_char:
                depth += 1
            elif ch == close_char:
                depth -= 1
                if depth == 0:
                    return text[open_brace_idx + 1 : i], i
        i += 1
    return text[open_brace_idx + 1 :], len(text) - 1


def _hcl_expr_to_json(expr: str) -> dict[str, Any] | None:
    """Convert simple HCL jsonencode({...}) bodies into Python dicts."""
    cleaned = re.sub(r'#[^\n]*', '', expr)
    cleaned = re.sub(r'//[^\n]*', '', cleaned)
    # Quote unquoted object keys: Key = ... -> "Key": ...
    cleaned = re.sub(r'([{\[,]\s*)([A-Za-z0-9_]+)\s*=', r'\1"\2":', cleaned)
    cleaned = re.sub(r'^(\s*)([A-Za-z0-9_]+)\s*=', r'\1"\2":', cleaned, flags=re.MULTILINE)
    # Remove trailing commas before } or ]
    cleaned = re.sub(r',\s*([}\]])', r'\1', cleaned)
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _extract_embedded_policies(body: str) -> dict[str, dict[str, Any]]:
    """Extract policy documents from heredocs or jsonencode() expressions."""
    found: dict[str, dict[str, Any]] = {}
    for match in _HEREDOC_RE.finditer(body):
        attr_name, _, content = match.group(1), match.group(2), match.group(3)
        try:
            parsed = json.loads(content.strip())
            if isinstance(parsed, dict):
                found[attr_name] = parsed
        except json.JSONDecodeError:
            continue

    for match in _JSONENCODE_RE.finditer(body):
        attr_name = match.group(1)
        paren_idx = match.end() - 1
        inner, _ = _extract_balanced_block(body, paren_idx, "(", ")")
        if parsed := _hcl_expr_to_json(inner.strip()):
            found[attr_name] = parsed

    return found


def _resolve_tf_ref(raw_ref: str, tf_names: dict[str, str]) -> str:
    """Resolve `aws_iam_role.dev.name` or `aws_iam_policy.foo.arn` to resource name."""
    raw_ref = raw_ref.strip().strip('"')
    parts = raw_ref.split(".")
    if len(parts) >= 2 and f"{parts[0]}.{parts[1]}" in tf_names:
        return tf_names[f"{parts[0]}.{parts[1]}"]
    if raw_ref.startswith("arn:aws:iam::"):
        return raw_ref.rsplit("/", 1)[-1]
    return raw_ref


def parse_terraform_hcl(
    content: str,
    source_file: str | None = None,
    env: EnvironmentModel | None = None,
) -> EnvironmentModel:
    """Parse AWS IAM Terraform blocks into an EnvironmentModel."""
    model = env or EnvironmentModel()
    if source_file and source_file not in model.source_files:
        model.source_files.append(source_file)

    blocks: list[tuple[str, str, str]] = []
    for match in _RESOURCE_HEADER_RE.finditer(content):
        res_type, tf_id = match.group(1), match.group(2)
        brace_idx = match.end() - 1
        body, _ = _extract_balanced_block(content, brace_idx, "{", "}")
        blocks.append((res_type, tf_id, body))

    tf_names: dict[str, str] = {}
    for res_type, tf_id, body in blocks:
        attrs = {m.group(1): m.group(2) for m in _STRING_ATTR_RE.finditer(body)}
        tf_names[f"{res_type}.{tf_id}"] = attrs.get("name", tf_id)

    # First pass: create roles, users, and standalone managed policies
    for res_type, tf_id, body in blocks:
        str_attrs = {m.group(1): m.group(2) for m in _STRING_ATTR_RE.finditer(body)}
        embedded = _extract_embedded_policies(body)
        res_name = str_attrs.get("name", tf_id)

        if res_type == "aws_iam_role":
            trust_raw = embedded.get("assume_role_policy")
            trust_doc = (
                parse_policy_dict(trust_raw, name=f"{res_name}-trust", source_file=source_file)
                if trust_raw
                else None
            )
            model.principals[res_name] = Principal(
                name=res_name,
                principal_type="role",
                arn=f"arn:aws:iam::{model.account_id}:role/{res_name}",
                trust_policy=trust_doc,
                is_admin_target="admin" in res_name.lower(),
            )
        elif res_type == "aws_iam_user":
            model.principals[res_name] = Principal(
                name=res_name,
                principal_type="user",
                arn=f"arn:aws:iam::{model.account_id}:user/{res_name}",
            )
        elif res_type == "aws_iam_policy":
            pol_raw = embedded.get("policy")
            if pol_raw:
                model.policies[res_name] = parse_policy_dict(
                    pol_raw,
                    name=res_name,
                    arn=f"arn:aws:iam::{model.account_id}:policy/{res_name}",
                    source_file=source_file,
                )

    # Second pass: inline policies and attachments
    for res_type, tf_id, body in blocks:
        str_attrs = {m.group(1): m.group(2) for m in _STRING_ATTR_RE.finditer(body)}
        ref_attrs = {m.group(1): m.group(2) for m in _REF_ATTR_RE.finditer(body)}
        embedded = _extract_embedded_policies(body)

        if res_type in ("aws_iam_role_policy", "aws_iam_user_policy"):
            target_key = "role" if res_type == "aws_iam_role_policy" else "user"
            target_raw = str_attrs.get(target_key) or ref_attrs.get(target_key, "")
            target_name = _resolve_tf_ref(target_raw, tf_names)
            pol_raw = embedded.get("policy")
            if target_name in model.principals and pol_raw:
                doc = parse_policy_dict(
                    pol_raw,
                    name=str_attrs.get("name", tf_id),
                    source_file=source_file,
                )
                model.principals[target_name].inline_policies.append(doc)

        elif res_type in ("aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment"):
            target_key = "role" if res_type == "aws_iam_role_policy_attachment" else "user"
            target_raw = str_attrs.get(target_key) or ref_attrs.get(target_key, "")
            policy_raw = str_attrs.get("policy_arn") or ref_attrs.get("policy_arn", "")
            target_name = _resolve_tf_ref(target_raw, tf_names)
            policy_name = _resolve_tf_ref(policy_raw, tf_names)

            # Recognize AWS managed AdministratorAccess ARN
            if policy_raw.endswith("AdministratorAccess") and policy_name not in model.policies:
                model.policies[policy_name] = PolicyDocument(
                    name=policy_name,
                    arn=policy_raw,
                    statements=[],
                )
            if target_name in model.principals and policy_name:
                if policy_name not in model.principals[target_name].attached_policies:
                    model.principals[target_name].attached_policies.append(policy_name)

    return model


def parse_terraform_file(path: Path, env: EnvironmentModel | None = None) -> EnvironmentModel:
    """Load and parse a `.tf` file into an EnvironmentModel."""
    return parse_terraform_hcl(path.read_text(encoding="utf-8"), source_file=str(path), env=env)
