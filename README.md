# Bastion — Zero-Config AppSec & Code Quality CLI (SAST, DAST, SCA, Secrets & Health)

[![CI](https://github.com/sebian-lab/bastion/actions/workflows/ci.yml/badge.svg)](https://github.com/sebian-lab/bastion/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sebian-lab/bastion?color=blue)](https://github.com/sebian-lab/bastion/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](#installation-15-second-setup)

A single, self-contained, cross-platform (**macOS, Linux, Windows**) security and code-quality CLI combining **12 industry-standard open-source engines** + **738 official `semgrep/semgrep-rules` rule files** behind **1 unified binary** (`bastion`).

**Fast zero-dependency mode by default** (~2–10s), with **opt-in long-run modes** for cross-file CodeQL taint analysis, live DAST, compiler-level Rust/C++ checks, and commit-by-commit trend tracking.

## Quick Demo

![Bastion CLI Demo](docs/demo.gif)

| CI New-Code Gate (`--new-only`) | Interactive HTML Dashboard (`--format html`) |
|---|---|
| ![Bastion CI New-Code Gate](docs/new-only.gif) | ![Bastion Security & Quality Dashboard](docs/dashboard.png) |

```text
╔══════════════════════════════════════════════════════════════════════╗
║  BASTION v3.0 — Portable SAST, DAST, SCA & Code Health Suite         ║
╚══════════════════════════════════════════════════════════════════════╝
  Target   : ./demo-project
  Mode     : fast   Duration: 2.1s   Files: 9
  Stack    : C(1), C++(1), CSS(1), Java(1), JavaScript(2), Python(1), Rust(1)
  Detected : Docker, Vite
  Health   : LOC:89   Complexity:4   Duplication:0.0% (0 blocks)

  Quality Grade:  F    Score: 0/100   Findings: 27 (collapsed 13 dupes)
  Severity : CRITICAL:7  HIGH:11  MEDIUM:5  LOW:3  INFO:1
  Category : SECURITY:18  BUG:4  BEST_PRACTICE:5
```

## Installation (15-Second Setup)

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/sebian-lab/bastion/main/install.ps1 | iex
```

**macOS / Linux:**
```bash
curl -fsSL https://raw.githubusercontent.com/sebian-lab/bastion/main/install.sh | sh
```

**Or build from source:**
```bash
git clone https://github.com/sebian-lab/bastion.git
cd bastion/src && go build -ldflags="-s -w" -o ../bastion .
```
On first run, Bastion automatically bootstraps the core scanner engines for your OS/arch into `~/.bastion/bin` (or run `bastion --setup`).

## Bundled Industry-Standard Open-Source Engines

| Engine | GitHub Repo | Mode | What It Checks |
|---|---|---|---|
| **Opengrep** | `opengrep/opengrep` + `semgrep/semgrep-rules` | Default | SAST across **JS/TS/Vite, Java, Python, C/C++, Rust, Docker, HTML** |
| **Cppcheck** | `danmar/cppcheck` | Default | Deep **C / C++** dataflow, unsafe calls, memory & UB (no compiler needed) |
| **Biome** | `biomejs/biome` | Default | **JS, TS, JSX, TSX, Vite, CSS, JSON** — linting, security, perf, `--fix` |
| **Oxlint** | `oxc-project/oxc` | Default | **JS, TS, JSX, TSX, Vite, React** — 500+ correctness & perf rules, `--fix` |
| **Ruff** | `astral-sh/ruff` | Default | **Python** — Bandit security (`S`), perf (`PERF`), bugs (`B`/`F`), complexity (`C90`), `--fix` |
| **Gitleaks** | `gitleaks/gitleaks` | Default | **All files** — hardcoded API keys, tokens, credentials & private keys |
| **Trivy** | `aquasecurity/trivy` | Default / `--cloud-k8s` | **SCA / CVEs**, IaC (`Dockerfile`, Terraform, K8s), plus live Kubernetes cluster audits |
| **OSV-Scanner** | `google/osv-scanner` | Default | **Google OSV** CVEs, supply-chain malware (`MAL-*`), Go/Rust call analysis + JS/Py reachability tagging |
| **scc** + **Dup Detector** | `boyter/scc` + built-in Go | Default | **LOC**, **cyclomatic complexity**, and SonarQube-style **copy-paste duplication %** |
| **CodeQL** | `github/codeql-cli-binaries` | `--deep` / `--long` | **Cross-file inter-procedural taint tracking** (`codeFlows` source → sink traces) |
| **Katana + Nuclei** | `projectdiscovery/katana` + `nuclei` | `--dast <url>` | **Live DAST**: JS/SPA endpoint crawling + live vulnerability/API/header scanning |
| **Clippy + Clang-Tidy** | `rust-lang/rust-clippy` + `llvm/clang-tidy` | `--compiler` / `--long` | Full compiler-backed type/lifetime checks when `cargo` / `clang-tidy` exist locally |

## Usage

### Fast Daily Scan (Default)
```bash
bastion .
bastion . --format html --out report.html
bastion . --format json --out report.json
bastion . --offline --fail-on high
```

### Long-Run Deep Audit & Enterprise Gates
```bash
# Full long-run audit (CodeQL cross-file taint + compiler checks + history snapshot)
bastion . --long --format html --out full-report.html

# Individual opt-in flags:
bastion . --deep                         # CodeQL cross-file taint analysis
bastion . --compiler                     # cargo clippy / clang-tidy + Rust call analysis
bastion . --dast http://localhost:8000   # Live DAST (auto-discovers FastAPI /openapi.json + SPA routes)
bastion . --dast "http://localhost:8000,http://localhost:5173" --dast-header "X-Admin-Key: dev_key"
bastion . --dast http://localhost:8000 --deep  # Full active injection DAST (XSS/SQLi/SSRF/LFI/RCE)
bastion . --cloud-k8s                    # Live Trivy Kubernetes cluster audit
bastion . --save-history                 # Save snapshot to .bastion/history.jsonl (enables HTML trend charts)
bastion . --new-only --fail-on high      # SonarQube-style "New Code" gate (only fail on newly introduced issues)
bastion . --fix                          # Apply deterministic Biome / Oxlint / Ruff auto-fixes before scanning
```

## GitHub Action (Drop-In CI)

```yaml
- uses: sebian-lab/bastion@main
  with:
    fail-on: high
    new-only: "true"
```

## Project Config (`.bastion.yml`)

Drop a `.bastion.yml` in any repo root (see [`.bastion.yml.example`](.bastion.yml.example)):

```yaml
fail_on: high
format: cli
exclude:
  - tests/fixtures/
ignore_rules:
  - lint/style/useTemplate
```

## AI Agent Skill (`npx skills`)

Install the Bastion skill for Antigravity, Claude Code, Cursor, or Codex in one command:

```bash
npx skills add sebian-lab/bastion
```

Defined in [`.agents/skills/bastion/SKILL.md`](.agents/skills/bastion/SKILL.md) so AI agents can run `bastion . --format json` and fix `CRITICAL`/`HIGH` findings automatically.

## Comparison

| Feature | Bastion | [SonarQube](https://www.sonarsource.com/products/sonarqube/) | [MegaLinter](https://github.com/oxsecurity/megalinter) | [Aikido](https://www.aikido.dev/) |
|---|---|---|---|---|
| Zero-Docker Cross-Platform Binary | Yes (macOS/Linux/Win) | No (Java + DB) | No (Docker) | SaaS only |
| Multi-Lang SAST + Taint | Opengrep + CodeQL | Built-in | Partial | Yes |
| Live DAST (SPA + OpenAPI) | Katana + Nuclei | No | No | Yes |
| SCA + Malware + Reachability | Trivy + OSV-Scanner | Plugin | Partial | Yes |
| Privacy & Cost | 100% Local & Free (MIT) | Free / Paid | Free | Paid per seat |
