"""Phase 4 tests: Compliance mapping, SARIF 2.1.0, Markdown/HTML export, and CI fail gates."""

import json
from pathlib import Path
from typer.testing import CliRunner

from cloud_iam_pathfinder.analyzer import analyze_static_misconfigurations
from cloud_iam_pathfinder.cli import app
from cloud_iam_pathfinder.compliance import evaluate_compliance, exceeds_fail_threshold
from cloud_iam_pathfinder.graph import analyze_attack_paths
from cloud_iam_pathfinder.parser import load_environment
from cloud_iam_pathfinder.reporting import export_html, export_markdown, export_sarif

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"


def test_compliance_controls_mapped() -> None:
    env = load_environment(EXAMPLES_DIR / "vulnerable_env.json")
    findings = analyze_static_misconfigurations(env)
    graph = analyze_attack_paths(env)
    report = evaluate_compliance(findings, graph)

    control_pairs = {(c.framework, c.control_id) for c in report.violated_controls}
    assert ("CIS AWS v3.0", "1.16") in control_pairs
    assert ("CIS AWS v3.0", "1.22") in control_pairs
    assert ("NIST 800-53 Rev.5", "AC-6") in control_pairs
    assert report.total_attack_paths > 0


def test_sarif_export_valid_structure() -> None:
    env = load_environment(EXAMPLES_DIR / "vulnerable_env.json")
    findings = analyze_static_misconfigurations(env)
    graph = analyze_attack_paths(env)
    compliance = evaluate_compliance(findings, graph)
    sarif = export_sarif(env, compliance, graph)

    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cloud-iam-pathfinder"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert "IAM-004" in rule_ids
    assert "IAM-PATH-001" in rule_ids
    assert len(run["results"]) >= len(findings) + len(graph.paths)


def test_markdown_and_html_reports_include_mermaid_and_summary() -> None:
    env = load_environment(EXAMPLES_DIR / "vulnerable_env.json")
    findings = analyze_static_misconfigurations(env)
    graph = analyze_attack_paths(env)
    compliance = evaluate_compliance(findings, graph)

    md = export_markdown(env, compliance, graph)
    assert "# Cloud & IAM Security Audit Report" in md
    assert "```mermaid" in md
    assert "CIS AWS v3.0" in md

    html_doc = export_html(env, compliance, graph)
    assert "<!DOCTYPE html>" in html_doc
    assert "mermaid" in html_doc
    assert "prod-admin-role" in html_doc


def test_cli_audit_ci_gate_exit_codes(tmp_path: Path) -> None:
    runner = CliRunner()
    sarif_out = tmp_path / "out.sarif"

    # With --fail-on none, exit code is 0 and SARIF file is written
    res_ok = runner.invoke(
        app,
        ["audit", str(EXAMPLES_DIR / "vulnerable_env.json"), "--format", "sarif", "--out", str(sarif_out), "--fail-on", "none"],
    )
    assert res_ok.exit_code == 0
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"

    # With --fail-on critical, exit code is 2
    res_fail = runner.invoke(
        app,
        ["audit", str(EXAMPLES_DIR / "vulnerable_env.json"), "--format", "md", "--fail-on", "critical"],
    )
    assert res_fail.exit_code == 2
    assert exceeds_fail_threshold(
        analyze_static_misconfigurations(load_environment(EXAMPLES_DIR / "vulnerable_env.json")),
        analyze_attack_paths(load_environment(EXAMPLES_DIR / "vulnerable_env.json")),
        "critical",
    )
