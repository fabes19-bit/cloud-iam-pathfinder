"""Core domain models for IAM policies, principals, resources, and findings."""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Normalized finding and risk severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]


class Statement(BaseModel):
    """Normalized IAM policy statement."""

    sid: Optional[str] = None
    effect: str = "Allow"
    actions: list[str] = Field(default_factory=list)
    not_actions: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    not_resources: list[str] = Field(default_factory=list)
    principals: list[str] = Field(default_factory=list)
    conditions: dict[str, Any] = Field(default_factory=dict)


class PolicyDocument(BaseModel):
    """Normalized IAM policy document."""

    name: str
    arn: Optional[str] = None
    version: str = "2012-10-17"
    statements: list[Statement] = Field(default_factory=list)
    source_file: Optional[str] = None
    raw: dict[str, Any] = Field(default_factory=dict)


class Principal(BaseModel):
    """Cloud identity principal (user, role, group, or service)."""

    name: str
    principal_type: str  # user | role | group | service
    arn: Optional[str] = None
    attached_policies: list[str] = Field(default_factory=list)
    inline_policies: list[PolicyDocument] = Field(default_factory=list)
    trust_policy: Optional[PolicyDocument] = None
    groups: list[str] = Field(default_factory=list)
    is_admin_target: bool = False
    tags: dict[str, str] = Field(default_factory=dict)


class ResourceNode(BaseModel):
    """Sensitive cloud resource target (e.g., S3 bucket, KMS key, SecretsManager secret)."""

    name: str
    resource_type: str
    arn: str
    sensitivity: Severity = Severity.HIGH
    resource_policy: Optional[PolicyDocument] = None


class EnvironmentModel(BaseModel):
    """Complete parsed cloud IAM environment."""

    account_id: str = "123456789012"
    principals: dict[str, Principal] = Field(default_factory=dict)
    policies: dict[str, PolicyDocument] = Field(default_factory=dict)
    resources: dict[str, ResourceNode] = Field(default_factory=dict)
    source_files: list[str] = Field(default_factory=list)

    def get_effective_policies(self, principal_name: str) -> list[PolicyDocument]:
        """Return all attached, inline, and group-inherited policies for a principal."""
        principal = self.principals.get(principal_name)
        if not principal:
            return []

        docs: list[PolicyDocument] = list(principal.inline_policies)
        for policy_ref in principal.attached_policies:
            if doc := self._resolve_policy(policy_ref):
                docs.append(doc)

        for group_name in principal.groups:
            group = self.principals.get(group_name)
            if not group:
                continue
            docs.extend(group.inline_policies)
            for policy_ref in group.attached_policies:
                if doc := self._resolve_policy(policy_ref):
                    docs.append(doc)
        return docs

    def _resolve_policy(self, policy_ref: str) -> Optional[PolicyDocument]:
        if policy_ref in self.policies:
            return self.policies[policy_ref]
        for doc in self.policies.values():
            if doc.arn == policy_ref or doc.name == policy_ref:
                return doc
        return None


class Finding(BaseModel):
    """Static IAM security misconfiguration finding."""

    rule_id: str
    title: str
    severity: Severity
    principal_name: Optional[str] = None
    policy_name: str
    statement_sid: Optional[str] = None
    description: str
    evidence: str
    remediation_hint: str
    source_file: Optional[str] = None
