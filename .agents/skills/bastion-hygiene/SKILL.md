---
name: bastion-hygiene
description: Organize repository directories, enforce multi-language file/directory naming with ls-lint, and refactor god-files, bloat, vague filenames, deep nesting, and mixed casing detected by Bastion's `hygiene` and `ls-lint` engines. Activate when asked to clean up repo structure, reduce bloat, or standardize naming.
---

# Bastion Architecture, Hygiene & Naming Skill

Use this skill when organizing a codebase, fixing structural bloat, or enforcing consistent multi-language file and directory naming.

## Quick Check

Run only the structural & naming engines (typically <100ms):
```bash
bastion . -agent --offline --engines hygiene,ls-lint
```

## Rules & Refactoring Playbook

| Rule ID | Meaning | How to Fix |
|---|---|---|
| `arch/god-file` | >800 non-empty LOC (`HIGH`) | Split by cohesive domain responsibility into focused modules (<400 LOC each) |
| `arch/large-module` | >400 non-empty LOC (`MEDIUM`) | Extract logical submodules/helpers before it becomes a god-file |
| `arch/dir-crowding` | >15 source files in one dir (`LOW`) | Group related files into feature or layer subdirectories |
| `arch/deep-nesting` | >5 directory levels deep (`LOW`) | Flatten redundant wrapper folders into concise feature paths |
| `arch/vague-filename` | Generic name (`utils`, `helpers`, `temp`, `misc`, `common`, etc.) | Rename after the specific domain or capability it owns |
| `arch/mixed-naming` | Siblings mix `snake_case`, `camelCase`, `kebab-case`, `PascalCase` | Standardize the directory on one convention and update imports |
| `arch/large-file` | Non-doc file >512 KB in source tree | Move datasets/bundles to a gitignored dir, add to `.bastion.yml` `exclude`, or load externally |
| `arch/missing-readme` | No root `README.md` (`INFO`) | Add a concise README with setup, entry points, scripts, and architecture |
| `naming/convention` (`ls-lint`) | Violates `.ls-lint.yml` (or Bastion's zero-config polyglot rules) | Rename file/dir to match the expected casing or adjust `.ls-lint.yml` |

## Adding a Project `.ls-lint.yml`

If the repo has no `.ls-lint.yml`, copy the starter template from `templates/ls-lint.yml` into the repository root and customize per language:
- **Python / Go / Rust**: `snake_case`
- **React/TSX/JSX**: `PascalCase | kebab-case`
- **TS/JS**: match existing repo convention (`kebab-case`, `camelCase`, or `snake_case`)
- **Directories**: `kebab-case` or `snake_case` (allow dot-prefixed config dirs like `.github`)

Always re-run `bastion . -agent --offline --engines hygiene,ls-lint` (and the project's test/typecheck command) after renaming or splitting files to confirm imports and conventions are clean.
