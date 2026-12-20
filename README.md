<div align="center">

# Bastion

**One binary. Fourteen security, architecture & code-quality engines. Zero Docker.**

[![CI](https://github.com/sebian-lab/bastion/actions/workflows/ci.yml/badge.svg)](https://github.com/sebian-lab/bastion/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sebian-lab/bastion?color=blue)](https://github.com/sebian-lab/bastion/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](#install)

<p>
  <a href="#install">Install</a> •
  <a href="#usage">Usage</a> •
  <a href="#engines">Engines</a> •
  <a href="#github-action">GitHub Action</a> •
  <a href="#ai-agent-skill">AI Agent Skill</a> •
  <a href="#comparison">Comparison</a>
</p>

<br />

<img src="docs/demo.gif" alt="Bastion CLI Demo" width="860" />

</div>

---

## Why Bastion?

Running SAST, DAST, dependency CVEs, secret scanning, linters, and code health normally means juggling 8–12 separate tools, Docker containers, or paid SaaS platforms.

**Bastion** wraps industry-standard open-source engines into **one fast, cross-platform Go CLI** with:
- **Zero-config auto-detection** across JS/TS/Vite, Python, Java, C/C++, Rust, Go, CSS, and Docker/IaC
- **Cross-engine deduplication** & unified `A`–`F` quality grading
- **6 output formats**: Colorized CLI, AI Agent digest (`-agent`), JSON, SARIF 2.1.0, Markdown, and a single-file dark-mode HTML dashboard
- **Smart `.gitignore` & generated-file filtering** (respects `.gitignore` + `.bastion.yml` `exclude`, skips `*.d.ts`/`*.min.js`/`.wrangler`, `--no-gitignore` opt-out)
- **Fast by default (~2–10s)**, with per-engine `--timeout`, opt-in `--deep` (CodeQL cross-file taint), `--dast` (Katana + Nuclei), and `--compiler` (`clippy`/`clang-tidy`)
- **Built for AI Coding Agents**: Run `bastion . -agent` for a compact, zero-ANSI, grouped digest with exact line lists and a prioritized fix plan (or `-agent --format json` for minified JSON with `agent` digest)

---

## Install

**Homebrew (macOS / Linux):**
```bash
brew install sebian-lab/tap/bastion
```

**macOS / Linux (curl):**
```bash
curl -fsSL https://raw.githubusercontent.com/sebian-lab/bastion/main/install.sh | sh
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/sebian-lab/bastion/main/install.ps1 | iex
```

**From source (Go 1.22+):**
```bash
git clone https://github.com/sebian-lab/bastion.git
cd bastion/src && go build -ldflags="-s -w" -o ../bastion .
```

> On first run, Bastion automatically downloads the required scanner binaries for your OS/arch into `~/.bastion/bin` (or run `bastion --setup`).

---

## Usage

### Fast Daily Scan & Live Watch Mode
```bash
bastion .                                     # Smart auto-config (Vite/Python/C++/URLs) + colorized CLI dashboard
bastion . -agent                              # Compact, grouped digest + prioritized fix plan for AI agents
bastion . -agent --format json                # Minified JSON with grouped `agent` summary
bastion . --watch                             # Live dev watch mode: targeted rescans + .bastion.yml hot-reload
bastion watch .                               # Shorthand for `bastion . --watch`
bastion . --init                              # Interactive setup/sync wizard for .bastion.yml
bastion . --yes                               # Auto-accept newly detected configs into .bastion.yml without prompts
bastion . --format html --out report.html     # Interactive dark-mode HTML report
bastion . --format json --out report.json     # Machine-readable JSON
bastion . --offline --fail-on high            # 100% offline CI quality gate
bastion . --no-gitignore --timeout 90s        # Include gitignored files and raise per-engine timeout
```

### Deep Audit, Live DAST & CI Gates
```bash
bastion . --long                              # CodeQL cross-file taint + compiler checks + history
bastion . --deep                              # CodeQL cross-file taint tracking only
bastion . --dast http://localhost:8000        # Live DAST (auto-discovers FastAPI /openapi.json + SPA routes)
bastion . --dast "http://localhost:8000,http://localhost:5173" --dast-header "X-Admin-Key: dev_key"
bastion . --save-history                      # Append snapshot to .bastion/history.jsonl (HTML trend charts)
bastion . --new-only --fail-on high           # "New Code" gate — fail only on newly introduced issues
bastion . --fix                               # Auto-fix deterministic Biome / Oxlint / Ruff issues
```

### Dashboard & CI Gate Previews

<details>
<summary><b>Interactive HTML Dashboard & New-Code CI Gate (click to expand)</b></summary>
<br />

**Interactive Dark-Mode HTML Dashboard (`--format html`)**
<p align="center">
  <img src="docs/dashboard.png" alt="Bastion HTML Dashboard" width="860" />
</p>

**New-Code Quality Gate (`--new-only --fail-on high`)**
<p align="center">
  <img src="docs/new-only.gif" alt="Bastion New-Code Gate" width="860" />
</p>

</details>

---

## Engines

| Layer | Engine | Mode | Coverage |
|---|---|---|---|
| **SAST** | [`opengrep/opengrep`](https://github.com/opengrep/opengrep) + [`semgrep-rules`](https://github.com/semgrep/semgrep-rules) | Default | JS/TS/Vite, Java, Python, C/C++, Rust, Docker, HTML |
| **Cross-File Taint** | [`github/codeql-cli-binaries`](https://github.com/github/codeql-cli-binaries) | `--deep` / `--long` | Inter-procedural source → sink dataflow (`codeFlows`) |
| **Live DAST** | [`projectdiscovery/katana`](https://github.com/projectdiscovery/katana) + [`nuclei`](https://github.com/projectdiscovery/nuclei) | `--dast <url>` | SPA route crawling, OpenAPI discovery, active web/API checks |
| **C / C++ Dataflow** | [`danmar/cppcheck`](https://github.com/danmar/cppcheck) | Default | Memory/buffer bugs, UB & perf without needing a compiler |
| **JS / TS / CSS** | [`biomejs/biome`](https://github.com/biomejs/biome) + [`oxc-project/oxc`](https://github.com/oxc-project/oxc) | Default | 500+ correctness, security, perf & CSS rules (`--fix`) |
| **Python** | [`astral-sh/ruff`](https://github.com/astral-sh/ruff) | Default | Bandit security (`S`), perf (`PERF`), bugs (`B`/`F`), complexity (`C90`) |
| **Secrets** | [`gitleaks/gitleaks`](https://github.com/gitleaks/gitleaks) | Default | API keys, tokens, credentials & private keys across all files |
| **SCA & Malware** | [`aquasecurity/trivy`](https://github.com/aquasecurity/trivy) + [`google/osv-scanner`](https://github.com/google/osv-scanner) | Default / `--cloud-k8s` | Dependency CVEs, `MAL-*` supply-chain malware, reachability & IaC |
| **Code Health** | [`boyter/scc`](https://github.com/boyter/scc) + built-in detector | Default | LOC, cyclomatic complexity & copy-paste duplication `%` |
| **Architecture & Hygiene** | Built-in Go scanner | Default | God-file bloat, dir crowding, deep nesting, vague/mixed naming |
| **Naming Rules** | [`loeffel-io/ls-lint`](https://github.com/loeffel-io/ls-lint) | Default | Multi-language file/directory casing conventions (`.ls-lint.yml` or zero-config) |
| **Compiler Boost** | `cargo clippy` + `clang-tidy` | `--compiler` / `--long` | Full type/lifetime checks when local toolchains are present |

---

## GitHub Action

Add Bastion to `.github/workflows/security.yml` to upload SARIF findings directly to GitHub's **Security** tab:

```yaml
- uses: sebian-lab/bastion@main
  with:
    fail-on: high
    new-only: "true"
```

## Project Config (`.bastion.yml`)

Drop a `.bastion.yml` in your repo root (see [`.bastion.yml.example`](.bastion.yml.example)):

```yaml
fail_on: high
format: cli
exclude:
  - tests/fixtures/
ignore_rules:
  - lint/style/useTemplate
```

## AI Agent Skills

Bastion ships with two reusable skills under [`.agents/skills/`](.agents/skills):

| Skill | File | Purpose |
|---|---|---|
| **`bastion`** | [`.agents/skills/bastion/SKILL.md`](.agents/skills/bastion/SKILL.md) | Run `bastion . -agent --offline`, triage grouped findings, auto-fix safe lint issues, and verify changes |
| **`bastion-hygiene`** | [`.agents/skills/bastion-hygiene/SKILL.md`](.agents/skills/bastion-hygiene/SKILL.md) | Fix god-files, bloat, crowding, deep nesting, vague/mixed naming, and scaffold `.ls-lint.yml` (includes starter template) |

### How to Add Them

**Option 1 — One-command install (`skills` CLI):**
```bash
npx skills add sebian-lab/bastion
```

**Option 2 — Manual global install (all projects):**
- **Windows (PowerShell — Antigravity / Codex / `.agents/skills`):**
  ```powershell
  git clone --depth 1 https://github.com/sebian-lab/bastion "$env:TEMP\bastion-skills"
  New-Item -ItemType Directory -Force "$HOME\.agents\skills" | Out-Null
  Copy-Item -Recurse -Force "$env:TEMP\bastion-skills\.agents\skills\*" "$HOME\.agents\skills\"
  Remove-Item -Recurse -Force "$env:TEMP\bastion-skills"
  ```
- **macOS / Linux (Antigravity / Codex / `.agents/skills`):**
  ```bash
  git clone --depth 1 https://github.com/sebian-lab/bastion /tmp/bastion-skills
  mkdir -p ~/.agents/skills
  cp -r /tmp/bastion-skills/.agents/skills/* ~/.agents/skills/
  rm -rf /tmp/bastion-skills
  ```
- **Claude Code / Cursor:** Copy the same `bastion` and `bastion-hygiene` folders into `~/.claude/skills/` or `~/.cursor/skills/` (or add them per-repo under `.claude/skills/`).

**Option 3 — Per-project install (team-shared):**
Copy `.agents/skills/bastion` and `.agents/skills/bastion-hygiene` into your target repository's `.agents/skills/` folder and commit them.

**Verify:**
```bash
bastion --list-engines
bastion . -agent --offline
```

---

## Comparison

| Feature | **Bastion** | [SonarQube](https://www.sonarsource.com/products/sonarqube/) | [MegaLinter](https://github.com/oxsecurity/megalinter) | [Aikido](https://www.aikido.dev/) |
|---|---|---|---|---|
| Zero-Docker Binary | Yes (macOS/Linux/Win) | No (Java + DB) | No (Docker) | SaaS only |
| Multi-Lang SAST + Taint | Opengrep + CodeQL | Built-in | Partial | Yes |
| Live DAST (SPA + OpenAPI) | Katana + Nuclei | No | No | Yes |
| SCA + Malware + Reachability | Trivy + OSV-Scanner | Plugin | Partial | Yes |
| Privacy & Cost | 100% Local & Free (MIT) | Free / Paid | Free | Paid per seat |
