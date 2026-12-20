package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"
)

func formatJSON(rep Report) (string, error) {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func formatCompactJSON(rep Report) (string, error) {
	b, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func isAutoFixableFinding(f Finding) bool {
	if f.Engine == "ruff" && f.Suggestion != "" {
		return true
	}
	if f.Engine == "biome" && strings.Contains(strings.ToLower(f.Suggestion), "safe fix") {
		return true
	}
	if f.Engine == "oxlint" && f.Suggestion != "" && (strings.Contains(f.RuleID, "no-const") || strings.Contains(f.RuleID, "no-array-sort")) {
		return true
	}
	return false
}

// buildAgentSummary groups repeated findings by (file, engine, rule_id) and produces
// a prioritized, token-efficient fix plan tailored for AI coding agents.
func buildAgentSummary(rep Report) *AgentSummary {
	type grpKey struct {
		file, engine, rule string
	}
	groups := make(map[grpKey]*AgentIssue)
	var order []grpKey
	autoFixable := 0
	var hasSecret, hasCrit, hasHigh, hasArch, hasNaming bool

	for _, f := range rep.Findings {
		if isAutoFixableFinding(f) {
			autoFixable++
		}
		if f.Category == "SECRET" {
			hasSecret = true
		}
		if f.Severity == "CRITICAL" {
			hasCrit = true
		}
		if f.Severity == "HIGH" {
			hasHigh = true
		}
		if f.Category == "ARCHITECTURE" {
			hasArch = true
			if f.Engine == "ls-lint" || f.RuleID == "arch/mixed-naming" || f.RuleID == "arch/vague-filename" {
				hasNaming = true
			}
		}

		k := grpKey{file: f.File, engine: f.Engine, rule: f.RuleID}
		if k.file == "" {
			k.file = "(project)"
		}
		g, ok := groups[k]
		if !ok {
			g = &AgentIssue{
				Severity:   f.Severity,
				Category:   f.Category,
				File:       k.file,
				Engine:     f.Engine,
				RuleID:     f.RuleID,
				Message:    f.Message,
				Suggestion: f.Suggestion,
				CWE:        f.CWE,
				Dataflow:   f.Dataflow,
			}
			groups[k] = g
			order = append(order, k)
		}
		g.Count++
		if sevRank(f.Severity) > sevRank(g.Severity) {
			g.Severity = f.Severity
		}
		if f.Line > 0 && len(g.Lines) < 12 {
			dup := false
			for _, ln := range g.Lines {
				if ln == f.Line {
					dup = true
					break
				}
			}
			if !dup {
				g.Lines = append(g.Lines, f.Line)
			}
		}
	}

	issues := make([]AgentIssue, 0, len(order))
	for _, k := range order {
		g := groups[k]
		sort.Ints(g.Lines)
		issues = append(issues, *g)
	}
	sort.Slice(issues, func(i, j int) bool {
		ri, rj := sevRank(issues[i].Severity), sevRank(issues[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if issues[i].Category != issues[j].Category {
			if issues[i].Category == "SECRET" {
				return true
			}
			if issues[j].Category == "SECRET" {
				return false
			}
		}
		if issues[i].Count != issues[j].Count {
			return issues[i].Count > issues[j].Count
		}
		if issues[i].File != issues[j].File {
			return issues[i].File < issues[j].File
		}
		return issues[i].RuleID < issues[j].RuleID
	})

	var steps []string
	if hasSecret {
		steps = append(steps, "Rotate/remove detected secrets immediately and move them to env vars or a secret manager.")
	}
	if hasCrit || hasHigh {
		steps = append(steps, "Fix CRITICAL and HIGH findings first (security, bugs, or god-files).")
	}
	if autoFixable > 0 {
		steps = append(steps, fmt.Sprintf("Run `bastion . --fix` to auto-fix ~%d deterministic lint issue(s).", autoFixable))
	}
	if hasArch {
		steps = append(steps, "Refactor flagged ARCHITECTURE bloat (split oversized modules, flatten deep folders, move large assets).")
	}
	if hasNaming {
		steps = append(steps, "Standardize inconsistent/vague filenames (optionally commit a `.ls-lint.yml`).")
	}

	return &AgentSummary{
		AutoFixable: autoFixable,
		NextSteps:   steps,
		Issues:      issues,
	}
}

// formatAgent renders a concise, zero-ANSI, grouped digest designed for AI coding agents.
func formatAgent(rep Report) string {
	agent := rep.Agent
	if agent == nil {
		agent = buildAgentSummary(rep)
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("BASTION_AGENT v%s | grade=%s score=%d/100 | files=%d loc=%d dup=%.1f%% | time=%dms\n",
		rep.Version, rep.Summary.Grade, rep.Summary.Score, rep.Stack.TotalFiles, rep.Health.LinesOfCode, rep.Health.DuplicationPct, rep.DurationMs))
	b.WriteString(fmt.Sprintf("target=%s | mode=%s | findings=%d (grouped=%d, dedup=%d)\n",
		rep.Target, rep.Mode, rep.Summary.TotalFindings, len(agent.Issues), rep.Summary.Deduplicated))
	b.WriteString(fmt.Sprintf("severity: CRIT=%d HIGH=%d MED=%d LOW=%d INFO=%d\n",
		rep.Summary.BySeverity["CRITICAL"], rep.Summary.BySeverity["HIGH"], rep.Summary.BySeverity["MEDIUM"], rep.Summary.BySeverity["LOW"], rep.Summary.BySeverity["INFO"]))

	var catParts []string
	for _, cat := range []string{"SECURITY", "DAST", "SECRET", "VULNERABILITY", "BUG", "PERFORMANCE", "BEST_PRACTICE", "ARCHITECTURE"} {
		if n := rep.Summary.ByCategory[cat]; n > 0 {
			catParts = append(catParts, fmt.Sprintf("%s=%d", cat, n))
		}
	}
	if len(catParts) > 0 {
		b.WriteString("category: " + strings.Join(catParts, " ") + "\n")
	}

	var engOK, engSkip, engErr []string
	for _, e := range rep.Engines {
		switch e.Status {
		case "ok":
			engOK = append(engOK, fmt.Sprintf("%s(%d)", e.Name, e.Findings))
		case "skipped":
			engSkip = append(engSkip, e.Name)
		case "error":
			msg := e.Name
			if e.Note != "" {
				msg += ":" + e.Note
			}
			engErr = append(engErr, msg)
		}
	}
	b.WriteString("engines: ok=[" + strings.Join(engOK, ",") + "]")
	if len(engSkip) > 0 {
		b.WriteString(" skip=[" + strings.Join(engSkip, ",") + "]")
	}
	if len(engErr) > 0 {
		b.WriteString(" err=[" + strings.Join(engErr, ",") + "]")
	}
	b.WriteString("\n")

	if len(agent.Issues) == 0 {
		b.WriteString("status: CLEAN (no issues found)\n")
		return b.String()
	}

	if len(agent.NextSteps) > 0 {
		b.WriteString("\nNEXT_STEPS:\n")
		for i, s := range agent.NextSteps {
			b.WriteString(fmt.Sprintf("  %d. %s\n", i+1, s))
		}
	}

	b.WriteString("\nISSUES (grouped by file+rule, highest priority first):\n")
	for _, it := range agent.Issues {
		loc := it.File
		if len(it.Lines) > 0 {
			ls := make([]string, len(it.Lines))
			for i, ln := range it.Lines {
				ls[i] = fmt.Sprintf("%d", ln)
			}
			suffix := ""
			if it.Count > len(it.Lines) {
				suffix = ",+" + fmt.Sprintf("%d", it.Count-len(it.Lines))
			}
			loc += ":" + strings.Join(ls, ",") + suffix
		}
		meta := ""
		if it.CWE != "" {
			meta += " [" + it.CWE + "]"
		}
		countTag := ""
		if it.Count > 1 {
			countTag = fmt.Sprintf(" x%d", it.Count)
		}
		b.WriteString(fmt.Sprintf("- [%s|%s]%s %s | %s (%s)%s\n  msg: %s\n",
			it.Severity, it.Category, countTag, loc, it.RuleID, it.Engine, meta, it.Message))
		if it.Dataflow != "" {
			b.WriteString("  flow: " + it.Dataflow + "\n")
		}
		if it.Suggestion != "" {
			b.WriteString("  fix: " + it.Suggestion + "\n")
		}
	}
	return b.String()
}

func formatCLI(rep Report, noColor bool) string {
	c := func(code, s string) string {
		if noColor {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}

	var b strings.Builder
	b.WriteString("\n")
	b.WriteString(c("1;36", "╔══════════════════════════════════════════════════════════════════════╗\n"))
	b.WriteString(c("1;36", fmt.Sprintf("║  BASTION v%-5s — Portable SAST, DAST, SCA & Code Health Suite     ║\n", rep.Version)))
	b.WriteString(c("1;36", "╚══════════════════════════════════════════════════════════════════════╝\n"))

	gradeColor := "1;32"
	switch rep.Summary.Grade {
	case "B":
		gradeColor = "1;36"
	case "C":
		gradeColor = "1;33"
	case "D", "F":
		gradeColor = "1;31"
	}

	b.WriteString(fmt.Sprintf("  Target   : %s\n", rep.Target))
	b.WriteString(fmt.Sprintf("  Mode     : %s   Duration: %dms   Files: %d\n", rep.Mode, rep.DurationMs, rep.Stack.TotalFiles))

	var langs []string
	for k, v := range rep.Stack.Languages {
		langs = append(langs, fmt.Sprintf("%s(%d)", k, v))
	}
	sort.Strings(langs)
	if len(langs) > 0 {
		b.WriteString(fmt.Sprintf("  Stack    : %s\n", strings.Join(langs, ", ")))
	}
	if len(rep.Stack.Frameworks) > 0 {
		b.WriteString(fmt.Sprintf("  Detected : %s\n", strings.Join(rep.Stack.Frameworks, ", ")))
	}
	b.WriteString(fmt.Sprintf("  Health   : LOC:%d   Complexity:%d   Duplication:%.1f%% (%d blocks)\n",
		rep.Health.LinesOfCode, rep.Health.Complexity, rep.Health.DuplicationPct, rep.Health.DuplicatedBlocks))

	newBadge := ""
	if rep.Summary.NewOnly {
		newBadge = c("1;35", " [NEW-ONLY GATE]")
	}
	b.WriteString("\n")
	b.WriteString(fmt.Sprintf("  Quality Grade: %s   Score: %s/100   Findings: %s (collapsed %d dupes)%s\n",
		c(gradeColor, " "+rep.Summary.Grade+" "),
		c("1", fmt.Sprintf("%d", rep.Summary.Score)),
		c("1", fmt.Sprintf("%d", rep.Summary.TotalFindings)),
		rep.Summary.Deduplicated,
		newBadge,
	))

	b.WriteString(fmt.Sprintf("  Severity : %s  %s  %s  %s  %s\n",
		c("1;31", fmt.Sprintf("CRITICAL:%d", rep.Summary.BySeverity["CRITICAL"])),
		c("31", fmt.Sprintf("HIGH:%d", rep.Summary.BySeverity["HIGH"])),
		c("33", fmt.Sprintf("MEDIUM:%d", rep.Summary.BySeverity["MEDIUM"])),
		c("36", fmt.Sprintf("LOW:%d", rep.Summary.BySeverity["LOW"])),
		c("90", fmt.Sprintf("INFO:%d", rep.Summary.BySeverity["INFO"])),
	))

	catOrder := []string{"SECURITY", "DAST", "SECRET", "VULNERABILITY", "BUG", "PERFORMANCE", "BEST_PRACTICE", "ARCHITECTURE"}
	var catParts []string
	for _, cat := range catOrder {
		if n := rep.Summary.ByCategory[cat]; n > 0 {
			catParts = append(catParts, fmt.Sprintf("%s:%d", cat, n))
		}
	}
	if len(catParts) > 0 {
		b.WriteString(fmt.Sprintf("  Category : %s\n", strings.Join(catParts, "  ")))
	}

	b.WriteString("\n  " + c("1", "Engines:") + "\n")
	for _, e := range rep.Engines {
		stBadge := c("32", "OK     ")
		if e.Status == "skipped" {
			stBadge = c("90", "SKIPPED")
		} else if e.Status == "error" {
			stBadge = c("31", "ERROR  ")
		}
		extra := ""
		if e.Note != "" {
			extra = " (" + e.Note + ")"
		}
		b.WriteString(fmt.Sprintf("    %-12s %s  findings:%-4d  %5dms  [%s]%s\n",
			e.Name, stBadge, e.Findings, e.DurationMs, e.Repo, extra))
	}

	if len(rep.Findings) == 0 {
		b.WriteString("\n  " + c("1;32", "✓ No issues found! Clean bill of health.") + "\n\n")
		return b.String()
	}

	byFile := make(map[string][]Finding)
	var files []string
	for _, f := range rep.Findings {
		fn := f.File
		if fn == "" {
			fn = "(project)"
		}
		if _, ok := byFile[fn]; !ok {
			files = append(files, fn)
		}
		byFile[fn] = append(byFile[fn], f)
	}
	sort.Strings(files)

	b.WriteString("\n  " + c("1", "Findings:") + "\n")
	for _, fn := range files {
		b.WriteString("\n  " + c("1;4", fn) + "\n")
		for _, f := range byFile[fn] {
			sevCol := "90"
			switch f.Severity {
			case "CRITICAL":
				sevCol = "1;31"
			case "HIGH":
				sevCol = "31"
			case "MEDIUM":
				sevCol = "33"
			case "LOW":
				sevCol = "36"
			}
			loc := fmt.Sprintf("L%d:%d", f.Line, f.Column)
			tags := ""
			if f.CWE != "" {
				tags += " " + c("35", "["+f.CWE+"]")
			}
			if f.Reachability != "" {
				rc := "33"
				if f.Reachability == "REACHABLE" {
					rc = "1;31"
				} else if f.Reachability == "DEV_ONLY" || f.Reachability == "LIKELY_UNUSED" {
					rc = "32"
				}
				tags += " " + c(rc, "["+f.Reachability+"]")
			}
			b.WriteString(fmt.Sprintf("    %-8s %s  %-13s %s%s\n",
				c("90", loc),
				c(sevCol, fmt.Sprintf("%-8s", f.Severity)),
				c("34", f.Category),
				f.Message,
				tags,
			))
			b.WriteString(fmt.Sprintf("             %s\n", c("90", fmt.Sprintf("engine=%s rule=%s", f.Engine, f.RuleID))))
			if f.Dataflow != "" {
				b.WriteString(fmt.Sprintf("             %s %s\n", c("36", "flow:"), f.Dataflow))
			}
			if f.Suggestion != "" {
				b.WriteString(fmt.Sprintf("             %s %s\n", c("32", "fix:"), f.Suggestion))
			}
		}
	}
	b.WriteString("\n")
	return b.String()
}

func formatMarkdown(rep Report) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# BASTION v%s Security & Quality Report\n\n", rep.Version))
	b.WriteString(fmt.Sprintf("- **Target**: `%s` (Mode: `%s`)\n", rep.Target, rep.Mode))
	b.WriteString(fmt.Sprintf("- **Quality Grade**: **%s** (%d/100)\n", rep.Summary.Grade, rep.Summary.Score))
	b.WriteString(fmt.Sprintf("- **Total Findings**: %d (CRITICAL: %d, HIGH: %d, MEDIUM: %d, LOW: %d, INFO: %d)\n",
		rep.Summary.TotalFindings,
		rep.Summary.BySeverity["CRITICAL"],
		rep.Summary.BySeverity["HIGH"],
		rep.Summary.BySeverity["MEDIUM"],
		rep.Summary.BySeverity["LOW"],
		rep.Summary.BySeverity["INFO"],
	))
	b.WriteString(fmt.Sprintf("- **Code Health**: %d LOC | Complexity: %d | Duplication: %.1f%% (%d blocks)\n",
		rep.Health.LinesOfCode, rep.Health.Complexity, rep.Health.DuplicationPct, rep.Health.DuplicatedBlocks))
	b.WriteString(fmt.Sprintf("- **Duration**: %dms across %d files (%d duplicate findings collapsed)\n\n",
		rep.DurationMs, rep.Stack.TotalFiles, rep.Summary.Deduplicated))

	b.WriteString("## Engines\n\n| Engine | Source Repo | Status | Findings | Duration |\n|---|---|---|---:|---:|\n")
	for _, e := range rep.Engines {
		b.WriteString(fmt.Sprintf("| `%s` | `%s` | %s | %d | %dms |\n", e.Name, e.Repo, e.Status, e.Findings, e.DurationMs))
	}

	b.WriteString("\n## Findings\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("No issues found.\n")
		return b.String()
	}
	b.WriteString("| Severity | Category | File | Line | Engine / Rule | Details |\n|---|---|---|---:|---|---|\n")
	for _, f := range rep.Findings {
		msg := strings.ReplaceAll(f.Message, "|", "\\|")
		msg = strings.ReplaceAll(msg, "\n", " ")
		if f.Reachability != "" {
			msg = "**[" + f.Reachability + "]** " + msg
		}
		if f.Dataflow != "" {
			msg += " _(Flow: " + strings.ReplaceAll(f.Dataflow, "|", "\\|") + ")_"
		}
		b.WriteString(fmt.Sprintf("| **%s** | %s | `%s` | %d | `%s` / `%s` | %s |\n",
			f.Severity, f.Category, f.File, f.Line, f.Engine, f.RuleID, msg))
	}
	return b.String()
}

func formatSARIF(rep Report) (string, error) {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRegion struct {
		StartLine   int `json:"startLine"`
		StartColumn int `json:"startColumn"`
	}
	type sarifArtLoc struct {
		URI string `json:"uri"`
	}
	type sarifPhysLoc struct {
		ArtifactLocation sarifArtLoc `json:"artifactLocation"`
		Region           sarifRegion `json:"region"`
	}
	type sarifLoc struct {
		PhysicalLocation sarifPhysLoc `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   sarifMsg   `json:"message"`
		Locations []sarifLoc `json:"locations"`
	}

	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		lvl := "warning"
		switch f.Severity {
		case "CRITICAL", "HIGH":
			lvl = "error"
		case "LOW", "INFO":
			lvl = "note"
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		col := f.Column
		if col < 1 {
			col = 1
		}
		txt := fmt.Sprintf("[%s] %s", f.Category, f.Message)
		if f.Dataflow != "" {
			txt += " | Flow: " + f.Dataflow
		}
		results = append(results, sarifResult{
			RuleID:  f.Engine + "/" + f.RuleID,
			Level:   lvl,
			Message: sarifMsg{Text: txt},
			Locations: []sarifLoc{{
				PhysicalLocation: sarifPhysLoc{
					ArtifactLocation: sarifArtLoc{URI: f.File},
					Region:           sarifRegion{StartLine: line, StartColumn: col},
				},
			}},
		})
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{
			map[string]any{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    rep.Tool,
						"version": rep.Version,
					},
				},
				"results": results,
			},
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func formatHTML(rep Report) string {
	jsonBytes, _ := json.Marshal(rep)
	safeJSON := strings.ReplaceAll(string(jsonBytes), "</", "<\\/")

	var buf bytes.Buffer
	buf.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BASTION v` + html.EscapeString(rep.Version) + ` Report — ` + html.EscapeString(rep.Target) + `</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --crit:#f85149; --high:#ff7b72; --med:#d29922; --low:#58a6ff; --info:#8b949e; --ok:#3fb950; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); padding:24px; }
  .wrap { max-width:1320px; margin:0 auto; }
  .header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:16px; border-bottom:1px solid var(--border); padding-bottom:18px; margin-bottom:20px; }
  .title { font-size:24px; font-weight:700; }
  .sub { color:var(--muted); font-size:13px; margin-top:4px; }
  .grade { font-size:34px; font-weight:800; padding:10px 22px; border-radius:12px; border:2px solid var(--border); background:var(--card); }
  .grade.A,.grade.B { color:var(--ok); border-color:var(--ok); }
  .grade.C { color:var(--med); border-color:var(--med); }
  .grade.D,.grade.F { color:var(--crit); border-color:var(--crit); }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }
  .card .k { font-size:11px; color:var(--muted); text-transform:uppercase; }
  .card .v { font-size:24px; font-weight:700; margin-top:4px; }
  .panel { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:20px; }
  .panel h3 { margin:0 0 10px 0; font-size:14px; color:var(--muted); text-transform:uppercase; }
  .controls { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px; }
  input,select { background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 12px; font-size:14px; }
  input { flex:1; min-width:220px; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; font-size:13px; }
  th,td { padding:10px 12px; text-align:left; border-bottom:1px solid var(--border); vertical-align:top; }
  th { color:var(--muted); font-weight:600; background:#1c2128; }
  .badge { display:inline-block; padding:2px 8px; border-radius:99px; font-size:11px; font-weight:700; margin-right:4px; }
  .CRITICAL,.REACHABLE { background:rgba(248,81,73,.2); color:var(--crit); }
  .HIGH { background:rgba(255,123,114,.18); color:var(--high); }
  .MEDIUM { background:rgba(210,153,34,.2); color:var(--med); }
  .LOW { background:rgba(88,166,255,.18); color:var(--low); }
  .INFO { background:rgba(139,148,158,.18); color:var(--info); }
  .DEV_ONLY,.LIKELY_UNUSED { background:rgba(63,185,80,.18); color:var(--ok); }
  code { font-family:ui-monospace,Consolas,monospace; font-size:12px; color:#a5d6ff; }
  .sugg { color:var(--ok); font-size:12px; margin-top:4px; }
  .flow { color:#79c0ff; font-size:12px; margin-top:4px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <div class="title">BASTION v` + html.EscapeString(rep.Version) + ` — Security &amp; Quality Dashboard</div>
      <div class="sub" id="meta"></div>
    </div>
    <div class="grade" id="grade"></div>
  </div>
  <div class="cards" id="cards"></div>
  <div class="panel" id="trendPanel" style="display:none">
    <h3>Commit-by-Commit Quality Trend</h3>
    <div id="trendSvg"></div>
  </div>
  <div class="controls">
    <input id="q" placeholder="Filter by file, rule, message, CWE, reachability...">
    <select id="sev"><option value="">All Severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option></select>
    <select id="cat"><option value="">All Categories</option><option>SECURITY</option><option>DAST</option><option>SECRET</option><option>VULNERABILITY</option><option>BUG</option><option>PERFORMANCE</option><option>BEST_PRACTICE</option><option>ARCHITECTURE</option></select>
    <select id="eng"><option value="">All Engines</option></select>
  </div>
  <table>
    <thead><tr><th>Severity</th><th>Category</th><th>Location</th><th>Engine / Rule</th><th>Message</th></tr></thead>
    <tbody id="rows"></tbody>
  </table>
</div>
<script>
const R = ` + safeJSON + `;
document.getElementById('meta').textContent = R.target + ' • mode=' + R.mode + ' • ' + R.stack.total_files + ' files • ' + R.duration_ms + 'ms • ' + R.timestamp;
const g = document.getElementById('grade');
g.textContent = R.summary.grade + ' (' + R.summary.score + ')';
g.classList.add(R.summary.grade);

const cards = [
  ['Findings', R.summary.total_findings, ''],
  ['Critical', R.summary.by_severity.CRITICAL || 0, 'color:var(--crit)'],
  ['High', R.summary.by_severity.HIGH || 0, 'color:var(--high)'],
  ['Medium', R.summary.by_severity.MEDIUM || 0, 'color:var(--med)'],
  ['Complexity', R.health.complexity || 0, 'color:var(--low)'],
  ['Duplication', (R.health.duplication_pct || 0) + '%', 'color:var(--low)'],
  ['Deduped', R.summary.deduplicated || 0, 'color:var(--ok)']
];
document.getElementById('cards').innerHTML = cards.map(([k,v,s]) => '<div class="card"><div class="k">'+k+'</div><div class="v" style="'+s+'">'+v+'</div></div>').join('');

if (R.history && R.history.length > 0) {
  document.getElementById('trendPanel').style.display = 'block';
  const pts = R.history.slice(-20);
  const w = 780, h = 110, pad = 16;
  const maxF = Math.max(1, ...pts.map(p => p.total_findings));
  const xStep = pts.length > 1 ? (w - pad*2)/(pts.length - 1) : 0;
  const scorePts = pts.map((p, i) => (pad + i*xStep) + ',' + (h - pad - (p.score/100)*(h - pad*2))).join(' ');
  const findPts = pts.map((p, i) => (pad + i*xStep) + ',' + (h - pad - (p.total_findings/maxF)*(h - pad*2))).join(' ');
  const labels = pts.map((p,i) => '<text x="'+(pad+i*xStep)+'" y="'+(h-2)+'" fill="#8b949e" font-size="9" text-anchor="middle">'+(p.commit||'')+'</text>').join('');
  document.getElementById('trendSvg').innerHTML =
    '<svg viewBox="0 0 '+w+' '+h+'" style="width:100%;max-height:130px">' +
    '<polyline fill="none" stroke="#3fb950" stroke-width="2.5" points="'+scorePts+'"/>' +
    '<polyline fill="none" stroke="#f85149" stroke-width="2" stroke-dasharray="4 3" points="'+findPts+'"/>' +
    labels + '</svg><div class="sub">Green solid: Score (0–100) • Red dashed: Total findings (last '+pts.length+' scans)</div>';
}

const engSel = document.getElementById('eng');
[...new Set((R.findings||[]).map(f=>f.engine))].sort().forEach(e=>{
  const o=document.createElement('option'); o.value=e; o.textContent=e; engSel.appendChild(o);
});

function esc(s){ return String(s||'').replace(/[&<>"]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
function render(){
  const q = document.getElementById('q').value.toLowerCase();
  const sev = document.getElementById('sev').value;
  const cat = document.getElementById('cat').value;
  const eng = engSel.value;
  const list = (R.findings||[]).filter(f =>
    (!sev || f.severity===sev) &&
    (!cat || f.category===cat) &&
    (!eng || f.engine===eng) &&
    (!q || (f.file+' '+f.rule_id+' '+f.message+' '+(f.cwe||'')+' '+(f.reachability||'')).toLowerCase().includes(q))
  );
  document.getElementById('rows').innerHTML = list.map(f =>
    '<tr>'+
      '<td><span class="badge '+f.severity+'">'+f.severity+'</span></td>'+
      '<td>'+esc(f.category)+'</td>'+
      '<td><code>'+esc(f.file)+':'+f.line+'</code></td>'+
      '<td><code>'+esc(f.engine)+'</code><br><code>'+esc(f.rule_id)+'</code>'+(f.cwe?' <span class="badge INFO">'+esc(f.cwe)+'</span>':'')+(f.reachability?' <span class="badge '+esc(f.reachability)+'">'+esc(f.reachability)+'</span>':'')+'</td>'+
      '<td>'+esc(f.message)+(f.dataflow?'<div class="flow">Dataflow: '+esc(f.dataflow)+'</div>':'')+(f.suggestion?'<div class="sugg">Fix: '+esc(f.suggestion)+'</div>':'')+'</td>'+
    '</tr>'
  ).join('') || '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:24px">No matching findings.</td></tr>';
}
['q','sev','cat','eng'].forEach(id => document.getElementById(id).addEventListener('input', render));
render();
</script>
</body>
</html>`)
	return buf.String()
}
