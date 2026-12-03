# CodeGuard v3.0 — Portable SAST, DAST, SCA, Cross-File Taint & Code Health Suite

A single, self-contained, portable **SonarQube + Aikido** replacement combining **12 industry-standard open-source GitHub tools** + **738 official `semgrep/semgrep-rules` rule files** behind **1 unified CLI binary** (`codeguard.exe`).

**Fast zero-dependency mode by default** (~2–10s), with **opt-in long-run modes** for cross-file CodeQL taint analysis, live DAST, compiler-level Rust/C++ checks, and commit-by-commit trend tracking.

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
```powershell
codeguard .
codeguard . --format html --out report.html
codeguard . --format json --out report.json
codeguard . --offline --fail-on high
```

### Long-Run Deep Audit & Enterprise Gates
```powershell
# Full long-run audit (CodeQL cross-file taint + compiler checks + history snapshot)
codeguard . --long --format html --out full-report.html

# Individual opt-in flags:
codeguard . --deep                         # CodeQL cross-file taint analysis
codeguard . --compiler                     # cargo clippy / clang-tidy + Rust call analysis
codeguard . --dast http://localhost:8000   # Live DAST (auto-discovers FastAPI /openapi.json + SPA routes)
codeguard . --dast "http://localhost:8000,http://localhost:5173" --dast-header "X-Admin-Key: dev_key"
codeguard . --dast http://localhost:8000 --deep  # Full active injection DAST (XSS/SQLi/SSRF/LFI/RCE)
codeguard . --cloud-k8s                    # Live Trivy Kubernetes cluster audit
codeguard . --save-history                 # Save snapshot to .codeguard/history.jsonl (enables HTML trend charts)
codeguard . --new-only --fail-on high      # SonarQube-style "New Code" gate (only fail on newly introduced issues)
codeguard . --fix                          # Apply deterministic Biome / Oxlint / Ruff auto-fixes before scanning
```

## GitHub Action (Drop-In CI)

```yaml
- uses: sebian-lab/codeguard@main
  with:
    fail-on: high
    new-only: "true"
```

## Project Config (`.codeguard.yml`)

Drop a `.codeguard.yml` in any repo root (see `.codeguard.yml.example`):

```yaml
fail_on: high
format: cli
exclude:
  - tests/fixtures/
ignore_rules:
  - lint/style/useTemplate
```

## Comparison

| Feature | CodeGuard | SonarQube Community | MegaLinter | Aikido |
|---|---|---|---|---|
| Zero-Docker Portable Binary | Yes | No (Java + DB) | No (Docker) | SaaS |
| Multi-Lang SAST + Taint | Opengrep + CodeQL | Built-in | Partial | Yes |
| Live DAST (SPA + OpenAPI) | Katana + Nuclei | No | No | Yes |
| SCA + Malware + Reachability | Trivy + OSV-Scanner | Plugin | Partial | Yes |
| Cost | Free (MIT) | Free / Paid | Free | Paid |
