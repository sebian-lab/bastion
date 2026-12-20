package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// generateDefaultLsLintYAML produces a zero-config polyglot .ls-lint.yml tailored to the detected stack.
func generateDefaultLsLintYAML(stack StackInfo, ig *ignoreMatcher) string {
	var b strings.Builder
	b.WriteString("ls:\n")
	// Directories: allow kebab-case or snake_case (and dot-prefixed config dirs like .github)
	b.WriteString("  .dir: regex:^[a-z0-9._-]+$\n")
	if stack.HasPython {
		b.WriteString("  .py: snake_case\n")
	}
	if stack.HasGo {
		b.WriteString("  .go: snake_case\n")
	}
	if stack.HasRust {
		b.WriteString("  .rs: snake_case\n")
	}
	if stack.HasJava {
		b.WriteString("  .java: PascalCase\n")
	}
	if stack.HasJS {
		b.WriteString("  .tsx: PascalCase | kebab-case\n")
		b.WriteString("  .jsx: PascalCase | kebab-case\n")
		b.WriteString("  .ts: camelCase | kebab-case | snake_case\n")
		b.WriteString("  .js: camelCase | kebab-case | snake_case\n")
		b.WriteString("  .mjs: kebab-case | snake_case | camelCase\n")
	}

	b.WriteString("\nignore:\n")
	seen := make(map[string]bool)
	for _, d := range ig.skipDirNames() {
		if !seen[d] {
			seen[d] = true
			b.WriteString("  - " + d + "\n")
		}
	}
	for _, f := range ig.skipFileNames() {
		if !seen[f] {
			seen[f] = true
			b.WriteString("  - " + f + "\n")
		}
	}
	return b.String()
}

// runLsLint executes loeffel-io/ls-lint (if installed) to enforce multi-language file and directory naming rules.
func runLsLint(binDir, target string, stack StackInfo, ig *ignoreMatcher) EngineResult {
	st := EngineStatus{Name: "ls-lint", Repo: "loeffel-io/ls-lint"}
	exe := filepath.Join(binDir, exeName("ls-lint"))
	if _, err := os.Stat(exe); err != nil {
		st.Status = "skipped"
		st.Note = "ls-lint not installed (run bastion --setup)"
		return EngineResult{Status: st}
	}

	args := []string{"--error-output-format", "json"}

	// Use project's own .ls-lint.yml/.yaml if present; otherwise create a zero-config temp file.
	hasConfig := fileExists(filepath.Join(target, ".ls-lint.yml")) || fileExists(filepath.Join(target, ".ls-lint.yaml"))
	if !hasConfig {
		tmp, err := os.CreateTemp("", "bastion-ls-lint-*.yml")
		if err != nil {
			st.Status = "error"
			st.Note = err.Error()
			return EngineResult{Status: st}
		}
		tmpPath := tmp.Name()
		_, wErr := tmp.WriteString(generateDefaultLsLintYAML(stack, ig))
		_ = tmp.Close()
		defer os.Remove(tmpPath)
		if wErr != nil {
			st.Status = "error"
			st.Note = wErr.Error()
			return EngineResult{Status: st}
		}
		args = append(args, "--config", tmpPath)
	}

	start := time.Now()
	stdout, stderr, _ := runCmdTimeout(exe, args, target, fastEngineTimeout)
	st.DurationMs = time.Since(start).Milliseconds()

	raw := bytes.TrimSpace(stdout)
	if len(raw) == 0 {
		raw = bytes.TrimSpace(stderr)
	}
	findings := parseLsLintJSON(target, raw, ig)
	st.Status = "ok"
	st.Findings = len(findings)
	return EngineResult{Status: st, Findings: findings}
}

// parseLsLintJSON parses ls-lint v2.3+ JSON error output into Bastion Findings.
func parseLsLintJSON(target string, raw []byte, ig *ignoreMatcher) []Finding {
	if idx := bytes.IndexByte(raw, '{'); idx >= 0 {
		raw = raw[idx:]
	} else {
		return nil
	}
	if len(raw) == 0 {
		return nil
	}

	// ls-lint emits: { "<path>": ["rule1", "rule2"] } or { "errors": { "<path>": [...] } }
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return nil
	}

	errMap := make(map[string][]string)
	if nested, ok := rawMap["errors"]; ok {
		_ = json.Unmarshal(nested, &errMap)
	} else {
		for k, v := range rawMap {
			var rules []string
			if json.Unmarshal(v, &rules) == nil {
				errMap[k] = rules
			}
		}
	}

	var keys []string
	for k := range errMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var findings []Finding
	for _, p := range keys {
		rel := relPath(target, p)
		if ig != nil && ig.shouldIgnore(rel, false) {
			continue
		}
		if isGeneratedOrMinified(rel) {
			continue
		}
		rules := errMap[p]
		expected := strings.Join(rules, " | ")
		if expected == "" {
			expected = "configured naming rule"
		}
		findings = append(findings, Finding{
			Engine:     "ls-lint",
			RuleID:     "naming/convention",
			Severity:   "LOW",
			Category:   "ARCHITECTURE",
			File:       rel,
			Line:       1,
			Column:     1,
			Message:    fmt.Sprintf("Filename/directory %q violates naming convention (%s).", filepath.Base(rel), expected),
			Suggestion: fmt.Sprintf("Rename to match %s (or override in .ls-lint.yml).", expected),
		})
	}
	return findings
}
