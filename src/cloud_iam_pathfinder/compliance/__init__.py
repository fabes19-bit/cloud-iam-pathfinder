"""Compliance framework mapping (CIS AWS Foundations, NIST SP 800-53, MITRE ATT&CK Cloud)."""

from .mapper import (
    ComplianceControl,
    ComplianceReport,
    EnrichedFinding,
    evaluate_compliance,
    exceeds_fail_threshold,
)

__all__ = [
    "ComplianceControl",
    "ComplianceReport",
    "EnrichedFinding",
    "evaluate_compliance",
    "exceeds_fail_threshold",
]
