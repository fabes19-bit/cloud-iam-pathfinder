# Cloud IAM Pathfinder (`cloud-iam-pathfinder`)

**Cloud IAM Pathfinder** is a progressive cloud security engineering toolkit that parses AWS IAM and Terraform IaC policies, builds directed privilege-escalation attack graphs, leverages the **Google Gemini Interactions API** (`google-genai`) to generate least-privilege rewrites with **closed-loop graph verification**, and exports **CIS/NIST-mapped compliance & SARIF 2.1.0** audit reports.

---

## Progressive Competency Architecture

Each phase in this repository builds directly upon the output of the previous layer:

```mermaid
flowchart LR
    P1["Phase 1: Policy & IaC Parser<br/>(AWS IAM JSON + Terraform HCL + Static Rules)"]
    P2["Phase 2: Attack-Path Graph Engine<br/>(Multi-hop Escalation + Blast Radius + Mermaid)"]
    P3["Phase 3: Gemini AI Security Analyst<br/>(Interactions API + Structured Least-Privilege + Closed-Loop Verifier)"]
    P4["Phase 4: Compliance & DevSecOps<br/>(CIS/NIST Mapping + SARIF 2.1.0 + HTML/MD + CI Gate)"]

    P1 --> P2 --> P3 --> P4
    P3 -. "Re-verify rewritten policy" .-> P1
```

### Phase 1 — Deterministic Cloud IAM & IaC Policy Parser
- Parses AWS IAM environment snapshots, standalone IAM policies, and Terraform `.tf` IAM blocks (`aws_iam_role`, `aws_iam_user`, `aws_iam_policy`, `aws_iam_role_policy_attachment`, heredoc & `jsonencode()`).
- Detects deterministic static misconfigurations (`IAM-001` wildcard `*:*`, `IAM-002` `NotAction` allow bypass, `IAM-003` unconditioned trust policies, `IAM-004` broad `iam:PassRole`, `IAM-005` IAM mutation escalation actions, `IAM-006` unscoped S3/KMS/Secrets data access).

### Phase 2 — Privilege-Escalation Attack-Path Graph Engine
- Evaluates effective permissions (including group inheritance and explicit `Deny` overrides) to construct a directed identity-to-crown-jewel attack graph.
- Models real-world escalation primitives (`STS-ASSUME-ROLE`, `PASSROLE-LAMBDA`, `PASSROLE-EC2`, `IAM-CREATE-POLICY-VERSION`, `IAM-ATTACH-POLICY`, `IAM-TRUST-HIJACK`, `IAM-CREATE-ACCESS-KEY`) mapped to MITRE ATT&CK Cloud.
- Calculates blast radius, hop-weighted risk scores, and exports Mermaid diagrams.

### Phase 3 — Gemini Interactions API Analyst & Closed-Loop Verifier
- Uses the official `google-genai` (`>=3.5.0`) **Interactions API** (`client.interactions.create`) with **Gemini 4** (`gemini-4-hydrogen`, `gemini-4-carbon`, `gemini-4-neon`, `gemini-4-argon`) and **Structured JSON Output** (`response_format`).
- **Closed-Loop Verification**: Never trusts LLM output blindly—automatically clones the `EnvironmentModel`, substitutes Gemini's rewritten least-privilege policy, and re-runs Phase 1 + Phase 2 to prove all escalation paths are broken (with stateful `previous_interaction_id` follow-up if paths remain).

### Phase 4 — Compliance Mapping, SARIF 2.1.0 & CI Guardrails
- Maps findings and attack paths to **CIS AWS Foundations Benchmark v3.0**, **NIST SP 800-53 Rev. 5**, and **MITRE ATT&CK Cloud**.
- Exports **SARIF 2.1.0** (for GitHub Code Scanning), **Markdown** executive/technical reports, and standalone **HTML** dashboards with embedded Mermaid diagrams.
- Provides configurable CI fail gates (`--fail-on critical|high|medium`).

---

## Quickstart

### Prerequisites
- Python 3.11+
- [`uv`](https://docs.astral.sh/uv/)
- Optional (for live Phase 3 Gemini remediation): `GEMINI_API_KEY` environment variable

### Install
```bash
git clone https://github.com/fabes19-bit/cloud-iam-pathfinder.git
cd cloud-iam-pathfinder
uv sync
```

### Usage

1. **Static scan (Phase 1):**
   ```bash
   uv run cloud-iam-pathfinder scan examples/vulnerable_env.json
   uv run cloud-iam-pathfinder scan examples/terraform_iam.tf
   ```

2. **Privilege-escalation graph & Mermaid export (Phase 2):**
   ```bash
   uv run cloud-iam-pathfinder graph examples/vulnerable_env.json --source dev-contractor --mermaid attack_graph.mmd
   ```

3. **Gemini least-privilege remediation + closed-loop verification (Phase 3):**
   ```bash
   # Preview the sanitized prompt payload first (no API call)
   uv run cloud-iam-pathfinder remediate examples/vulnerable_env.json --principal ci-deployer-role --dry-run

   # Run live with GEMINI_API_KEY set
   uv run cloud-iam-pathfinder remediate examples/vulnerable_env.json \
     --principal ci-deployer-role \
     --intent "Read CI build artifacts from arn:aws:s3:::acme-deploy-artifacts/* only" \
     --model gemini-4-carbon \
     --out remediated_policy.json
   ```

4. **Compliance audit & SARIF / HTML / Markdown reports (Phase 4):**
   ```bash
   uv run cloud-iam-pathfinder audit examples/vulnerable_env.json --format md --out audit_report.md
   uv run cloud-iam-pathfinder audit examples/vulnerable_env.json --format html --out audit_report.html
   uv run cloud-iam-pathfinder audit examples/vulnerable_env.json --format sarif --out audit.sarif --fail-on high
   ```

### Run Tests
```bash
uv run pytest -v
```
