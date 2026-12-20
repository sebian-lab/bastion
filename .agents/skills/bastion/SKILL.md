---
name: bastion
description: Run Bastion v3.2+ (`bastion . -agent`) for fast SAST, DAST, SCA, secret scanning, lint, and architecture/naming checks; interpret grouped findings, auto-fix safe issues, and verify changes before finishing. Activate when auditing code, checking security/bugs/bloat, or verifying edits.
---

# Bastion Security, Quality & Architecture Skill

Use `bastion` after meaningful code edits or when asked to audit a repo for security vulnerabilities, leaked secrets, dependency CVEs, bugs, performance issues, code bloat, or naming mistakes.

## Core Agent Workflow

1. **Fast scan (default — zero ANSI, grouped by file+rule, prioritized fix plan)**:
   ```bash
   bastion . -agent --offline
   ```
2. **Structured JSON for parsing (`agent.auto_fixable`, `agent.next_steps`, `agent.issues`)**:
   ```bash
   bastion . -agent --offline --format json
   ```
3. **Auto-fix safe lint/style issues first, then re-scan**:
   ```bash
   bastion . --fix --offline
   bastion . -agent --offline
   ```
4. **Fix remaining findings in priority order**:
   1. `SECRET` / `CRITICAL` (rotate/remove credentials immediately)
   2. `HIGH` (security, bugs, or `arch/god-file` bloat)
   3. `MEDIUM` (correctness, performance, `arch/large-module`)
   4. `LOW` / `INFO` (style, naming, crowding, missing `README.md`)

## Useful Flags

| Command | When to Use |
|---|---|
| `bastion . --new-only --fail-on high` | CI / PR gate: fail only on newly introduced issues |
| `bastion . --dast http://localhost:8000` | Live DAST (Katana + Nuclei + OpenAPI discovery) |
| `bastion . --no-gitignore` | Include gitignored files (e.g., local `.env` / `.dev.vars`) |
| `bastion . --timeout 90s` | Raise per-engine timeout for large monorepos |
| `bastion . --engines hygiene,ls-lint` | Run only architecture & naming checks (~50ms) |
| `bastion . --long` | Deep audit: CodeQL cross-file taint + compiler checks + history |
| `bastion --list-engines` | Verify which scanner binaries are `READY` vs `MISSING` |

## Interpreting `-agent` Output

- Header reports `grade`, `score`, clean `files` (respects `.gitignore` and skips generated/minified files), `loc`, `dup%`, and `time`.
- `NEXT_STEPS` gives the ordered remediation plan, including approximate `--fix` count.
- Repeated issues on the same `(file, engine, rule_id)` are collapsed into one line with `xN` and exact line numbers (e.g., `x9 src/lib/analytics.ts:250,255,...`).
- For JSON mode, check `agent.issues[]`, `summary.grade`, and `findings[]` (`severity`, `category`, `file`, `line`, `rule_id`, `cwe`, `reachability`, `dataflow`, `suggestion`).

## Error Recovery & Pitfalls

- **Missing optional engines (`cppcheck`, `codeql`)**: Core scans still work. Run `bastion --setup` to fetch core engines (including `ls-lint`), or use `update-engines.ps1 -IncludeCodeQL` for CodeQL/Cppcheck.
- **Noisy generated/seed directories**: Bastion respects root `.gitignore` and skips `*.d.ts`, `*.min.js`, `.wrangler`, `dist-assets`, etc. Add extra paths under `exclude:` in `.bastion.yml`.
- **Disable specific engines per repo**: Set `hygiene: false` or `ls_lint: false` in `.bastion.yml`, or add rule IDs to `ignore_rules:`.
- **Secret skipped note from `gitleaks`**: By default gitignored files like `.dev.vars` are skipped with a note; pass `--no-gitignore` only when explicitly auditing local secret files.
- **Do not run interactive `--init` in non-interactive agent loops**: Use `--yes` if auto-updating `.bastion.yml`, or edit `.bastion.yml` directly.
