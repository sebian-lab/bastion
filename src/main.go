package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const version = "3.0.0"

func sevRank(s string) int {
	switch s {
	case "CRITICAL":
		return 5
	case "HIGH":
		return 4
	case "MEDIUM":
		return 3
	case "LOW":
		return 2
	default:
		return 1
	}
}

func computeSummary(findings []Finding, dedupCount int, newOnly bool) Summary {
	bySev := map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
	byCat := make(map[string]int)
	byEng := make(map[string]int)

	penalty := 0
	for _, f := range findings {
		bySev[f.Severity]++
		byCat[f.Category]++
		byEng[f.Engine]++
		switch f.Severity {
		case "CRITICAL":
			penalty += 15
		case "HIGH":
			penalty += 8
		case "MEDIUM":
			penalty += 3
		case "LOW":
			penalty += 1
		}
	}
	score := 100 - penalty
	if score < 0 {
		score = 0
	}
	grade := "A"
	switch {
	case score >= 90 && bySev["CRITICAL"] == 0:
		grade = "A"
	case score >= 75 && bySev["CRITICAL"] == 0:
		grade = "B"
	case score >= 55:
		grade = "C"
	case score >= 35:
		grade = "D"
	default:
		grade = "F"
	}

	return Summary{
		Score:         score,
		Grade:         grade,
		TotalFindings: len(findings),
		Deduplicated:  dedupCount,
		NewOnly:       newOnly,
		BySeverity:    bySev,
		ByCategory:    byCat,
		ByEngine:      byEng,
	}
}

// smartDeduplicate collapses overlapping findings on the same (file, line, category) across engines,
// keeping the highest-severity / richest finding (preserving CWE, fix suggestion, and dataflow trace).
func smartDeduplicate(findings []Finding) ([]Finding, int) {
	best := make(map[string]Finding)
	var order []string
	dedupCount := 0

	for _, f := range findings {
		var key string
		if f.Category == "VULNERABILITY" {
			key = fmt.Sprintf("vuln|%s|%s", strings.ToLower(f.File), strings.ToUpper(f.RuleID))
		} else if f.Category == "DAST" {
			key = fmt.Sprintf("dast|%s|%s", strings.ToLower(f.File), strings.ToLower(f.RuleID))
		} else {
			key = fmt.Sprintf("%s|%d|%s", strings.ToLower(f.File), f.Line, f.Category)
		}

		existing, ok := best[key]
		if !ok {
			best[key] = f
			order = append(order, key)
			continue
		}
		dedupCount++
		replace := false
		if sevRank(f.Severity) > sevRank(existing.Severity) {
			replace = true
		} else if sevRank(f.Severity) == sevRank(existing.Severity) {
			if existing.Dataflow == "" && f.Dataflow != "" {
				replace = true
			} else if existing.CWE == "" && f.CWE != "" {
				replace = true
			} else if existing.Suggestion == "" && f.Suggestion != "" {
				replace = true
			}
		}
		if replace {
			if f.Suggestion == "" {
				f.Suggestion = existing.Suggestion
			}
			if f.CWE == "" {
				f.CWE = existing.CWE
			}
			if f.Dataflow == "" {
				f.Dataflow = existing.Dataflow
			}
			best[key] = f
		} else {
			if existing.Suggestion == "" {
				existing.Suggestion = f.Suggestion
			}
			if existing.CWE == "" {
				existing.CWE = f.CWE
			}
			if existing.Dataflow == "" {
				existing.Dataflow = f.Dataflow
			}
			best[key] = existing
		}
	}

	out := make([]Finding, 0, len(order))
	for _, k := range order {
		out = append(out, best[k])
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := sevRank(out[i].Severity), sevRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out, dedupCount
}

func main() {
	format := flag.String("format", "cli", "Output format: cli, json, sarif, html, md")
	outFile := flag.String("out", "", "Write report to file instead of stdout")
	offline := flag.Bool("offline", false, "Run completely offline (skip online DB/pack downloads)")
	enginesFlag := flag.String("engines", "", "Comma-separated engines (opengrep,cppcheck,biome,oxlint,ruff,gitleaks,trivy,osv-scanner,codeql,nuclei,compiler)")
	failOn := flag.String("fail-on", "none", "Exit with code 1 if findings >= severity (critical, high, medium, low, none)")
	noColor := flag.Bool("no-color", false, "Disable ANSI colors in CLI output")
	listEngines := flag.Bool("list-engines", false, "List all bundled engines and exit")

	// Long-run & enterprise opt-in flags (default `codeguard .` stays fast & zero-deps)
	longRun := flag.Bool("long", false, "Long-run full audit mode (enables --deep CodeQL + --compiler + --save-history)")
	deep := flag.Bool("deep", false, "Enable cross-file inter-procedural taint analysis via CodeQL")
	compiler := flag.Bool("compiler", false, "Enable compiler-level checks (cargo clippy, clang-tidy, osv rust call-analysis)")
	dastURL := flag.String("dast", "", "Run live DAST against URL(s) (comma-separated or @urls.txt; auto-discovers FastAPI /openapi.json)")
	dastHeader := flag.String("dast-header", "", "Custom HTTP header(s) for DAST, semicolon-separated (e.g. \"X-Admin-Key: secret;Authorization: Bearer tok\")")
	cloudK8s := flag.Bool("cloud-k8s", false, "Run Trivy Kubernetes cluster security audit against active kubeconfig context")
	saveHistory := flag.Bool("save-history", false, "Append scan snapshot to .codeguard/history.jsonl for trend charts & baselines")
	newOnly := flag.Bool("new-only", false, "SonarQube-style New Code gate: only report findings new since last baseline/git change")
	autoFix := flag.Bool("fix", false, "Auto-fix deterministic lint/style issues with Biome, Oxlint, and Ruff before scanning")
	setupEngines := flag.Bool("setup", false, "Download/refresh core cross-platform scanner engines into ~/.codeguard/bin")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `CodeGuard v%s — Portable SAST, DAST, SCA, Taint & Code Health Suite

Usage:
  codeguard [flags] [target-path]

Fast Daily Mode (zero dependencies, ~2-10s):
  codeguard .
  codeguard . --format html --out report.html
  codeguard . --new-only --fail-on high

Long-Run Deep Audit Mode:
  codeguard . --long
  codeguard . --deep --compiler --dast http://localhost:5173 --save-history --format html --out full.html

Flags:
`, version)
		flag.PrintDefaults()
	}

	// Support flags before OR after positional target path
	var targetArg string
	var flagArgs []string
	rawArgs := os.Args[1:]
	valueFlags := map[string]bool{"format": true, "out": true, "engines": true, "fail-on": true, "dast": true, "dast-header": true}
	for i := 0; i < len(rawArgs); i++ {
		a := rawArgs[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && i+1 < len(rawArgs) {
				name := strings.TrimLeft(a, "-")
				if valueFlags[name] {
					i++
					flagArgs = append(flagArgs, rawArgs[i])
				}
			}
		} else if targetArg == "" {
			targetArg = a
		}
	}
	_ = flag.CommandLine.Parse(flagArgs)

	if *longRun {
		*deep = true
		*compiler = true
		*saveHistory = true
	}

	exePath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error locating executable: %v\n", err)
		os.Exit(2)
	}
	baseDir := filepath.Dir(exePath)
	binDir, rulesRoot := resolveAssetDirs(baseDir)

	if *setupEngines {
		ensureCoreEngines(binDir, true)
		fmt.Println("CodeGuard engines ready in:", binDir)
		return
	}

	if *listEngines {
		fmt.Println("Bundled Industry-Standard Portable Engines (v" + version + "):")
		for _, item := range [][3]string{
			{"opengrep", exeName("opengrep"), "opengrep/opengrep + semgrep-rules (SAST: JS/Vite, Java, Python, C/C++, Rust, Docker)"},
			{"cppcheck", filepath.Join("cppcheck", exeName("cppcheck")), "danmar/cppcheck (C/C++ memory leaks, null-ptr, UB & perf without compiler)"},
			{"biome", exeName("biome"), "biomejs/biome (JS, TS, JSX, TSX, Vite, CSS, JSON quality & security)"},
			{"oxlint", exeName("oxlint"), "oxc-project/oxc (JS, TS, JSX, TSX, Vite, React correctness & perf)"},
			{"ruff", exeName("ruff"), "astral-sh/ruff (Python security, perf, bugs, complexity, modernization)"},
			{"gitleaks", exeName("gitleaks"), "gitleaks/gitleaks (Secrets, API keys & credentials across all files)"},
			{"trivy", exeName("trivy"), "aquasecurity/trivy (Dependency CVEs/SCA, IaC & --cloud-k8s)"},
			{"osv-scanner", exeName("osv-scanner"), "google/osv-scanner (Google OSV CVEs, supply-chain malware & Go/Rust call analysis)"},
			{"scc", exeName("scc"), "boyter/scc (LOC, cyclomatic complexity & code health metrics)"},
			{"codeql", filepath.Join("codeql", exeName("codeql")), "github/codeql-cli-binaries (--deep / --long cross-file taint tracking)"},
			{"nuclei", exeName("nuclei"), "projectdiscovery/nuclei (--dast <url> live vulnerability & API scanning)"},
			{"katana", exeName("katana"), "projectdiscovery/katana (--dast <url> JS/SPA endpoint crawler)"},
		} {
			exe := filepath.Join(binDir, item[1])
			status := "MISSING"
			if _, err := os.Stat(exe); err == nil {
				status = "READY"
			}
			fmt.Printf("  %-12s [%-7s] %s\n", item[0], status, item[2])
		}
		return
	}

	if targetArg == "" {
		targetArg = "."
	}
	targetAbs, err := filepath.Abs(targetArg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid target path: %v\n", err)
		os.Exit(2)
	}
	if _, err := os.Stat(targetAbs); err != nil {
		fmt.Fprintf(os.Stderr, "target path does not exist: %s\n", targetAbs)
		os.Exit(2)
	}

	allowEngine := map[string]bool{
		"opengrep": true, "cppcheck": true, "biome": true, "oxlint": true,
		"ruff": true, "gitleaks": true, "trivy": true, "osv-scanner": true,
		"codeql": *deep, "nuclei": *dastURL != "", "compiler": *compiler, "trivy-k8s": *cloudK8s,
	}
	if *enginesFlag != "" {
		for k := range allowEngine {
			allowEngine[k] = false
		}
		for _, e := range strings.Split(*enginesFlag, ",") {
			name := strings.TrimSpace(strings.ToLower(e))
			allowEngine[name] = true
			if name == "codeql" {
				*deep = true
			}
			if name == "compiler" {
				*compiler = true
			}
		}
	}

	startAll := time.Now()
	projCfg := loadProjectConfig(targetAbs)
	if *failOn == "none" && projCfg.FailOn != "" {
		*failOn = projCfg.FailOn
	}
	if *format == "cli" && projCfg.Format != "" {
		*format = projCfg.Format
	}
	if *dastURL == "" && projCfg.Dast != "" {
		*dastURL = projCfg.Dast
	}
	if *dastHeader == "" && projCfg.DastHeader != "" {
		*dastHeader = projCfg.DastHeader
	}
	if !*offline && projCfg.Offline {
		*offline = true
	}
	if !*offline {
		ensureCoreEngines(binDir, false)
	}
	stack := detectStack(targetAbs)

	if *autoFix {
		fixedBy := runAutoFix(binDir, targetAbs, stack)
		if len(fixedBy) > 0 {
			fmt.Fprintf(os.Stderr, "Auto-fix applied via: %s\n", strings.Join(fixedBy, ", "))
		}
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	var statuses []EngineStatus
	var allFindings []Finding
	var health HealthMetrics

	wg.Add(1)
	go func() {
		defer wg.Done()
		health = runSCC(binDir, targetAbs)
	}()

	launch := func(name string, fn func() EngineResult) {
		if !allowEngine[name] {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := fn()
			mu.Lock()
			statuses = append(statuses, res.Status)
			allFindings = append(allFindings, res.Findings...)
			mu.Unlock()
		}()
	}

	launch("opengrep", func() EngineResult { return runOpengrep(binDir, rulesRoot, targetAbs, stack) })
	launch("cppcheck", func() EngineResult { return runCppcheck(binDir, targetAbs, stack) })
	launch("biome", func() EngineResult { return runBiome(binDir, targetAbs, stack) })
	launch("oxlint", func() EngineResult { return runOxlint(binDir, targetAbs, stack) })
	launch("ruff", func() EngineResult { return runRuff(binDir, targetAbs, stack) })
	launch("gitleaks", func() EngineResult { return runGitleaks(binDir, targetAbs) })
	launch("trivy", func() EngineResult { return runTrivy(binDir, targetAbs, stack, *offline) })
	launch("osv-scanner", func() EngineResult { return runOSVScanner(binDir, targetAbs, stack, *offline, *compiler) })

	if *deep || allowEngine["codeql"] {
		launch("codeql", func() EngineResult { return runCodeQL(binDir, targetAbs, stack, *offline) })
	}
	if *dastURL != "" {
		var hdrs []string
		for _, h := range strings.Split(*dastHeader, ";") {
			if t := strings.TrimSpace(h); t != "" {
				hdrs = append(hdrs, t)
			}
		}
		launch("nuclei", func() EngineResult { return runDAST(binDir, *dastURL, hdrs, *deep) })
	}
	if *compiler || allowEngine["compiler"] {
		launch("compiler", func() EngineResult { return runCompilerChecks(targetAbs, stack) })
	}
	if *cloudK8s {
		launch("trivy-k8s", func() EngineResult { return runTrivyK8s(binDir) })
	}

	wg.Wait()

	sort.Slice(statuses, func(i, j int) bool { return statuses[i].Name < statuses[j].Name })
	cleanFindings, dedupCount := smartDeduplicate(allFindings)
	cleanFindings = applyConfigFilters(cleanFindings, projCfg)
	cleanFindings = annotateReachability(targetAbs, stack, cleanFindings)
	cleanFindings = attachFingerprints(targetAbs, cleanFindings)

	history := loadHistory(targetAbs)
	if *newOnly {
		cleanFindings = filterNewOnly(targetAbs, cleanFindings, history)
	}

	var modeParts []string
	if *longRun {
		modeParts = append(modeParts, "long")
	} else {
		if *deep {
			modeParts = append(modeParts, "deep")
		}
		if *compiler {
			modeParts = append(modeParts, "compiler")
		}
	}
	if *dastURL != "" {
		modeParts = append(modeParts, "dast")
	}
	if *cloudK8s {
		modeParts = append(modeParts, "k8s")
	}
	if *offline {
		modeParts = append(modeParts, "offline")
	}
	if len(modeParts) == 0 {
		modeParts = append(modeParts, "fast")
	}

	rep := Report{
		Tool:       "codeguard",
		Version:    version,
		Target:     targetAbs,
		Mode:       strings.Join(modeParts, "+"),
		Timestamp:  time.Now().Format(time.RFC3339),
		DurationMs: time.Since(startAll).Milliseconds(),
		Stack:      stack,
		Health:     health,
		Summary:    computeSummary(cleanFindings, dedupCount, *newOnly),
		Engines:    statuses,
		Findings:   cleanFindings,
		History:    history,
	}

	if *saveHistory && !*newOnly {
		if err := saveHistoryEntry(targetAbs, rep); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not save history: %v\n", err)
		} else {
			rep.History = loadHistory(targetAbs)
		}
	}

	var output string
	switch strings.ToLower(*format) {
	case "cli", "text":
		output = formatCLI(rep, *noColor)
	case "json":
		output, err = formatJSON(rep)
	case "sarif":
		output, err = formatSARIF(rep)
	case "html":
		output = formatHTML(rep)
	case "md", "markdown":
		output = formatMarkdown(rep)
	default:
		fmt.Fprintf(os.Stderr, "unsupported format: %s (use cli, json, sarif, html, md)\n", *format)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error formatting output: %v\n", err)
		os.Exit(2)
	}

	if *outFile != "" {
		if err := os.WriteFile(*outFile, []byte(output), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "error writing output file: %v\n", err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "CodeGuard report written to %s (Grade: %s, Findings: %d, Deduped: %d)\n",
			*outFile, rep.Summary.Grade, rep.Summary.TotalFindings, rep.Summary.Deduplicated)
	} else {
		fmt.Print(output)
	}

	threshold := strings.ToUpper(*failOn)
	if threshold != "NONE" && threshold != "" {
		minRank := sevRank(threshold)
		for _, f := range cleanFindings {
			if sevRank(f.Severity) >= minRank {
				os.Exit(1)
			}
		}
	}
}
