package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestIgnoreMatcherGitignoreAndGenerated(t *testing.T) {
	tmp := t.TempDir()
	writeTestFile(t, tmp, ".gitignore", strings.Join([]string{
		"node_modules/",
		".wrangler/",
		"r2-seed/",
		"dist-assets/",
		".dev.vars",
		"*.log",
	}, "\n"))
	writeTestFile(t, tmp, "r2-seed/item.json", `{}`)
	writeTestFile(t, tmp, "src/app.ts", `export const a = 1;`)
	writeTestFile(t, tmp, "worker-configuration.d.ts", `export type X = any;`)

	cfg := ProjectConfig{Exclude: []string{"legacy/"}}
	ig := newIgnoreMatcher(tmp, cfg, true)

	if !ig.shouldIgnore(".wrangler/tmp/bundle.js", false) {
		t.Error("expected .wrangler file to be ignored")
	}
	if !ig.shouldIgnore("r2-seed", true) {
		t.Error("expected r2-seed dir to be ignored")
	}
	if !ig.shouldIgnore("dist-assets/index.html", false) {
		t.Error("expected dist-assets file to be ignored")
	}
	if !ig.shouldIgnore(".dev.vars", false) {
		t.Error("expected .dev.vars to be ignored")
	}
	if !ig.shouldIgnore("debug.log", false) {
		t.Error("expected *.log to be ignored")
	}
	if !ig.shouldIgnore("legacy/old.ts", false) {
		t.Error("expected .bastion.yml exclude legacy/ to be ignored")
	}
	if ig.shouldIgnore("src/app.ts", false) {
		t.Error("did not expect src/app.ts to be ignored")
	}

	if !isGeneratedOrMinified("worker-configuration.d.ts") {
		t.Error("expected .d.ts to be marked generated")
	}
	if !isGeneratedOrMinified("dist/app.min.js") {
		t.Error("expected .min.js to be marked generated")
	}
	if isGeneratedOrMinified("src/app.ts") {
		t.Error("did not expect src/app.ts to be marked generated")
	}

	// Verify --no-gitignore disables .gitignore patterns while keeping built-ins & .bastion.yml excludes
	igNoGI := newIgnoreMatcher(tmp, cfg, false)
	if igNoGI.shouldIgnore(".dev.vars", false) {
		t.Error("expected .dev.vars NOT ignored when useGitignore=false")
	}
	if !igNoGI.shouldIgnore("legacy/old.ts", false) {
		t.Error("expected .bastion.yml exclude to remain ignored when useGitignore=false")
	}
}

func TestSmartDeduplicatePreservesDistinctSameEngineRules(t *testing.T) {
	findings := []Finding{
		{Engine: "biome", RuleID: "ruleA", Severity: "MEDIUM", Category: "BUG", File: "src/a.ts", Line: 10, Message: "A"},
		{Engine: "biome", RuleID: "ruleB", Severity: "MEDIUM", Category: "BUG", File: "src/a.ts", Line: 10, Message: "B"},
		{Engine: "oxlint", RuleID: "ox-rule", Severity: "HIGH", Category: "BUG", File: "src/a.ts", Line: 10, Message: "OX"},
	}
	out, dedup := smartDeduplicate(findings)
	if len(out) != 2 {
		t.Fatalf("expected 2 findings (cross-engine collapsed, distinct same-engine kept), got %d: %+v", len(out), out)
	}
	if dedup != 1 {
		t.Fatalf("expected dedup=1, got %d", dedup)
	}
	if out[0].Severity != "HIGH" {
		t.Errorf("expected HIGH finding to win cross-engine dedup, got %+v", out[0])
	}
}

func TestHygieneDetectsAgentAntiPatterns(t *testing.T) {
	tmp := t.TempDir()

	// God-file (> 800 non-empty lines)
	var god strings.Builder
	for i := 0; i < 820; i++ {
		god.WriteString(fmt.Sprintf("export const v%d = %d;\n", i, i))
	}
	writeTestFile(t, tmp, "src/lib/analytics.ts", god.String())

	// Vague filename
	writeTestFile(t, tmp, "src/lib/utils.ts", "export const x = 1;\n")

	// Mixed naming styles in same directory
	writeTestFile(t, tmp, "scripts/build_app.mjs", "console.log(1);\n")
	writeTestFile(t, tmp, "scripts/seedLocal.mjs", "console.log(2);\n")

	// Deep nesting (> 5 levels)
	writeTestFile(t, tmp, "src/a/b/c/d/e/f/leaf.ts", "export const z = 1;\n")

	// Directory crowding (> 15 files)
	for i := 0; i < 16; i++ {
		writeTestFile(t, tmp, fmt.Sprintf("src/crowded/mod%d.ts", i), "export const n = 1;\n")
	}

	ig := newIgnoreMatcher(tmp, ProjectConfig{}, true)
	res := runHygiene(tmp, ig)
	if res.Status.Status != "ok" {
		t.Fatalf("expected hygiene status ok, got %+v", res.Status)
	}

	gotRules := make(map[string]bool)
	for _, f := range res.Findings {
		gotRules[f.RuleID] = true
	}
	for _, want := range []string{
		"arch/god-file",
		"arch/vague-filename",
		"arch/mixed-naming",
		"arch/deep-nesting",
		"arch/dir-crowding",
		"arch/missing-readme",
	} {
		if !gotRules[want] {
			t.Errorf("expected hygiene rule %s, got findings: %+v", want, res.Findings)
		}
	}
}

func TestParseLsLintJSON(t *testing.T) {
	tmp := t.TempDir()
	raw := []byte(`{"src/UserCard.py":["snake_case"],"src/bad-dir":["kebab-case","snake_case"]}`)
	ig := newIgnoreMatcher(tmp, ProjectConfig{}, true)
	findings := parseLsLintJSON(tmp, raw, ig)
	if len(findings) != 2 {
		t.Fatalf("expected 2 ls-lint findings, got %d: %+v", len(findings), findings)
	}
	if findings[0].Category != "ARCHITECTURE" || findings[0].Engine != "ls-lint" {
		t.Errorf("unexpected ls-lint finding metadata: %+v", findings[0])
	}
}

func TestFormatAgentGroupsRepeatedIssues(t *testing.T) {
	rep := Report{
		Tool:       "BASTION",
		Version:    version,
		Target:     "/repo",
		Mode:       "offline+agent",
		DurationMs: 120,
		Stack:      StackInfo{TotalFiles: 5},
		Health:     HealthMetrics{LinesOfCode: 500, DuplicationPct: 1.2},
		Findings: []Finding{
			{Engine: "biome", RuleID: "lint/style/noNonNullAssertion", Severity: "LOW", Category: "BEST_PRACTICE", File: "src/auth.ts", Line: 10, Message: "Forbidden non-null assertion."},
			{Engine: "biome", RuleID: "lint/style/noNonNullAssertion", Severity: "LOW", Category: "BEST_PRACTICE", File: "src/auth.ts", Line: 25, Message: "Forbidden non-null assertion."},
			{Engine: "hygiene", RuleID: "arch/god-file", Severity: "HIGH", Category: "ARCHITECTURE", File: "src/analytics.ts", Line: 1, Message: "Oversized file", Suggestion: "Split module."},
		},
	}
	rep.Summary = computeSummary(rep.Findings, 0, false)
	out := formatAgent(rep)
	if !strings.Contains(out, "BASTION_AGENT v"+version) {
		t.Errorf("missing agent header:\n%s", out)
	}
	if !strings.Contains(out, "x2 src/auth.ts:10,25") {
		t.Errorf("expected grouped x2 issue in agent output:\n%s", out)
	}
	if !strings.Contains(out, "NEXT_STEPS:") {
		t.Errorf("expected NEXT_STEPS section in agent output:\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("agent output must not contain ANSI escape codes:\n%s", out)
	}
}
