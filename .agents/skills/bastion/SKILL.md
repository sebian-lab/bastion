---
name: bastion
description: Run Bastion security, SAST, DAST, SCA, secret, and code-health scans on any repository and interpret or fix findings.
---

# Bastion Security & Code Quality Skill

Use `bastion` when asked to audit a codebase for security vulnerabilities, secrets, CVEs, bugs, performance issues, or code health.

## Commands

- **AI agent digest (compact, grouped by file+rule, prioritized fix plan)**:
  ```bash
  bastion . -agent --offline
  ```
- **Compact JSON with `agent` digest**:
  ```bash
  bastion . -agent --offline --format json
  ```
- **Fast full-stack scan (pretty JSON)**:
  ```bash
  bastion . --offline --format json --out bastion-report.json
  ```
- **Auto-fix deterministic lint/style issues first**:
  ```bash
  bastion . --fix --offline --format json
  ```
- **Live DAST against a running local/staging server**:
  ```bash
  bastion . --dast http://localhost:8000 --format json
  ```
- **New-code quality gate**:
  ```bash
  bastion . --new-only --fail-on high
  ```

## Interpreting Results

Read `summary.grade`, `summary.score`, and `findings[]` (`severity`, `category`, `file`, `line`, `rule_id`, `message`, `cwe`, `reachability`, `dataflow`, `suggestion`). Prioritize `CRITICAL` and `HIGH` findings with `reachability: "REACHABLE"` or `category: "SECRET"` first.
