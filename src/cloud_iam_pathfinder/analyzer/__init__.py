"""Static IAM security misconfiguration analyzer."""

from .static_rules import analyze_static_misconfigurations

__all__ = ["analyze_static_misconfigurations"]
