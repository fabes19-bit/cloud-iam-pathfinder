"""Unified environment loader for JSON and Terraform files or directories."""

from __future__ import annotations

from pathlib import Path

from cloud_iam_pathfinder.models import EnvironmentModel
from cloud_iam_pathfinder.parser.iam_json import parse_iam_json_file
from cloud_iam_pathfinder.parser.terraform_hcl import parse_terraform_file


def load_environment(target: Path | str) -> EnvironmentModel:
    """Load an IAM EnvironmentModel from a `.json` file, `.tf` file, or directory."""
    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(f"Target path does not exist: {path}")

    env = EnvironmentModel()
    files = [path] if path.is_file() else sorted(path.rglob("*"))

    parsed_any = False
    for file_path in files:
        if not file_path.is_file():
            continue
        suffix = file_path.suffix.lower()
        if suffix == ".json":
            parse_iam_json_file(file_path, env=env)
            parsed_any = True
        elif suffix == ".tf":
            parse_terraform_file(file_path, env=env)
            parsed_any = True

    if not parsed_any:
        raise ValueError(f"No .json or .tf IAM files found at {path}")

    return env
