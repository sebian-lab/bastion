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

const version = "3.2.0"

// ScanOptions holds all resolved runtime options for single-shot and watch-mode scans.
type ScanOptions struct {
	TargetAbs   string
	BinDir      string
	RulesRoot   string
	Format      string
	OutFile     string
	Offline      bool
	FailOn       string
	NoColor      bool
	AgentMode    bool
	UseGitignore bool
	Timeout      time.Duration
	LongRun      bool
	Deep         bool
	Compiler     bool
	DastURL      string
	DastHeader   string
	CloudK8s     bool
	SaveHistory  bool
	NewOnly      bool
	AutoFix      bool
	AutoAccept   bool
	NoAutoConfig bool
	EnginesFlag  string
	AllowEngine  map[string]bool
	ProjCfg      ProjectConfig

	// Track explicit CLI flags so hot-reloading .bastion.yml never clobbers CLI overrides.
	CLIFailOn     string
	CLIFormat     string
	CLIDastURL    string
	CLIDastHeader string
	CLIOffline    bool
	CLICompiler   bool
}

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

// smartDeduplicate collapses overlapping findings across DIFFERENT engines on the same (file, line, category)
// (plus duplicate CVEs/DAST hits), while preserving distinct rules emitted by the same engine on the same line.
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
		} else if f.Category == "ARCHITECTURE" || f.Line <= 0 {
			// Never collapse distinct structural/naming rules or file-level (line 0) diagnostics.
			key = fmt.Sprintf("rule|%s|%d|%s|%s", strings.ToLower(f.File), f.Line, f.Engine, strings.ToLower(f.RuleID))
		} else {
			key = fmt.Sprintf("%s|%d|%s", strings.ToLower(f.File), f.Line, f.Category)
		}

		existing, ok := best[key]
		if !ok {
			best[key] = f
			order = append(order, key)
			continue
		}
		// Keep distinct rules from the SAME engine on the same line (e.g. noUnusedImports + noUnusedVariables).
		if existing.Engine == f.Engine && !strings.EqualFold(existing.RuleID, f.RuleID) {
			altKey := key + "|" + strings.ToLower(f.Engine) + "|" + strings.ToLower(f.RuleID)
			if _, exists := best[altKey]; !exists {
				best[altKey] = f
				order = append(order, altKey)
				continue
			}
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

func buildAllowEngineMap(opts *ScanOptions) map[string]bool {
	allow := map[string]bool{
		"opengrep": true, "cppcheck": true, "biome": true, "oxlint": true,
		"ruff": true, "gitleaks": true, "trivy": true, "osv-scanner": true,
		"hygiene": opts.ProjCfg.HygieneEnabled(),
		"ls-lint": opts.ProjCfg.LsLintEnabled(),
		"codeql":  opts.Deep, "nuclei": opts.DastURL != "", "compiler": opts.Compiler, "trivy-k8s": opts.CloudK8s,
	}
	if opts.EnginesFlag != "" {
		for k := range allow {
			allow[k] = false
		}
		for _, e := range strings.Split(opts.EnginesFlag, ",") {
			name := strings.TrimSpace(strings.ToLower(e))
			allow[name] = true
			if name == "codeql" {
				opts.Deep = true
			}
			if name == "compiler" {
				opts.Compiler = true
			}
		}
	}
	return allow
}

func applyProjectConfigToOptions(opts *ScanOptions) {
	opts.FailOn = opts.CLIFailOn
	if opts.FailOn == "none" && opts.ProjCfg.FailOn != "" {
		opts.FailOn = opts.ProjCfg.FailOn
	}
	opts.Format = opts.CLIFormat
	if opts.Format == "cli" && opts.ProjCfg.Format != "" {
		opts.Format = opts.ProjCfg.Format
	}
	opts.DastURL = opts.CLIDastURL
	if opts.DastURL == "" && opts.ProjCfg.Dast != "" {
		opts.DastURL = opts.ProjCfg.Dast
	}
	opts.DastHeader = opts.CLIDastHeader
	if opts.DastHeader == "" && opts.ProjCfg.DastHeader != "" {
		opts.DastHeader = opts.ProjCfg.DastHeader
	}
	opts.Offline = opts.CLIOffline || opts.ProjCfg.Offline
	opts.Compiler = opts.CLICompiler || opts.ProjCfg.Compiler
	opts.AllowEngine = buildAllowEngineMap(opts)
}

// executeScan runs either all enabled engines (subset == nil) or a targeted subset (in --watch mode),
// merging with cached results from untouched engines for near-instant feedback.
func executeScan(opts ScanOptions, subset map[string]bool, prevCache map[string]EngineResult, prevHealth HealthMetrics) (Report, map[string]EngineResult, HealthMetrics) {
	startAll := time.Now()
	if opts.Timeout > 0 {
		fastEngineTimeout = opts.Timeout
	}
	ig := newIgnoreMatcher(opts.TargetAbs, opts.ProjCfg, opts.UseGitignore)
	stack := detectStack(opts.TargetAbs, ig)

	if opts.AutoFix {
		fixedBy := runAutoFix(opts.BinDir, opts.TargetAbs, stack, ig)
		if len(fixedBy) > 0 {
			fmt.Fprintf(os.Stderr, "Auto-fix applied via: %s\n", strings.Join(fixedBy, ", "))
		}
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	results := make(map[string]EngineResult, len(prevCache)+14)
	for k, v := range prevCache {
		if opts.AllowEngine[k] {
			results[k] = v
		}
	}

	health := prevHealth
	if subset == nil || prevHealth.TotalLines == 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			health = runSCC(opts.BinDir, opts.TargetAbs, ig)
		}()
	}

	shouldRun := func(name string) bool {
		if !opts.AllowEngine[name] {
			return false
		}
		if subset == nil {
			return true
		}
		return subset[name]
	}

	launch := func(name string, fn func() EngineResult) {
		if !shouldRun(name) {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := fn()
			mu.Lock()
			results[name] = res
			mu.Unlock()
		}()
	}

	launch("opengrep", func() EngineResult { return runOpengrep(opts.BinDir, opts.RulesRoot, opts.TargetAbs, stack, ig) })
	launch("cppcheck", func() EngineResult { return runCppcheck(opts.BinDir, opts.TargetAbs, stack, opts.ProjCfg.CppCompileDB) })
	launch("biome", func() EngineResult { return runBiome(opts.BinDir, opts.TargetAbs, stack, ig) })
	launch("oxlint", func() EngineResult { return runOxlint(opts.BinDir, opts.TargetAbs, stack, ig) })
	launch("ruff", func() EngineResult { return runRuff(opts.BinDir, opts.TargetAbs, stack) })
	launch("gitleaks", func() EngineResult { return runGitleaks(opts.BinDir, opts.TargetAbs, ig) })
	launch("trivy", func() EngineResult { return runTrivy(opts.BinDir, opts.TargetAbs, stack, opts.Offline, ig) })
	launch("osv-scanner", func() EngineResult { return runOSVScanner(opts.BinDir, opts.TargetAbs, stack, opts.Offline, opts.Compiler) })
	launch("hygiene", func() EngineResult { return runHygiene(opts.TargetAbs, ig) })
	launch("ls-lint", func() EngineResult { return runLsLint(opts.BinDir, opts.TargetAbs, stack, ig) })

	if opts.Deep || opts.AllowEngine["codeql"] {
		launch("codeql", func() EngineResult { return runCodeQL(opts.BinDir, opts.TargetAbs, stack, opts.Offline) })
	}
	if opts.DastURL != "" {
		var hdrs []string
		for _, h := range strings.Split(opts.DastHeader, ";") {
			if t := strings.TrimSpace(h); t != "" {
				hdrs = append(hdrs, t)
			}
		}
		launch("nuclei", func() EngineResult { return runDAST(opts.BinDir, opts.DastURL, hdrs, opts.Deep) })
	}
	if opts.Compiler || opts.AllowEngine["compiler"] {
		launch("compiler", func() EngineResult { return runCompilerChecks(opts.TargetAbs, stack, opts.ProjCfg.CppCompileDB) })
	}
	if opts.CloudK8s {
		launch("trivy-k8s", func() EngineResult { return runTrivyK8s(opts.BinDir) })
	}

	wg.Wait()

	var statuses []EngineStatus
	var allFindings []Finding
	for _, res := range results {
		statuses = append(statuses, res.Status)
		allFindings = append(allFindings, res.Findings...)
	}

	sort.Slice(statuses, func(i, j int) bool { return statuses[i].Name < statuses[j].Name })
	// Filter BEFORE deduplicating so ignored/excluded findings cannot suppress real findings or inflate dedup counts.
	filteredFindings := applyConfigFilters(allFindings, opts.ProjCfg)
	cleanFindings, dedupCount := smartDeduplicate(filteredFindings)
	cleanFindings = annotateReachability(opts.TargetAbs, stack, ig, cleanFindings)
	cleanFindings = attachFingerprints(opts.TargetAbs, cleanFindings)

	history := loadHistory(opts.TargetAbs)
	if opts.NewOnly {
		cleanFindings = filterNewOnly(opts.TargetAbs, cleanFindings, history)
	}

	var modeParts []string
	if opts.LongRun {
		modeParts = append(modeParts, "long")
	} else {
		if opts.Deep {
			modeParts = append(modeParts, "deep")
		}
		if opts.Compiler {
			modeParts = append(modeParts, "compiler")
		}
	}
	if opts.DastURL != "" {
		modeParts = append(modeParts, "dast")
	}
	if opts.CloudK8s {
		modeParts = append(modeParts, "k8s")
	}
	if opts.Offline {
		modeParts = append(modeParts, "offline")
	}
	if opts.AgentMode {
		modeParts = append(modeParts, "agent")
	}
	if len(modeParts) == 0 {
		modeParts = append(modeParts, "fast")
	}

	rep := Report{
		Tool:       "BASTION",
		Version:    version,
		Target:     opts.TargetAbs,
		Mode:       strings.Join(modeParts, "+"),
		Timestamp:  time.Now().Format(time.RFC3339),
		DurationMs: time.Since(startAll).Milliseconds(),
		Stack:      stack,
		Health:     health,
		Summary:    computeSummary(cleanFindings, dedupCount, opts.NewOnly),
		Engines:    statuses,
		Findings:   cleanFindings,
		History:    history,
	}
	if opts.AgentMode {
		rep.Agent = buildAgentSummary(rep)
	}

	if opts.SaveHistory && !opts.NewOnly {
		if err := saveHistoryEntry(opts.TargetAbs, rep); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not save history: %v\n", err)
		} else {
			rep.History = loadHistory(opts.TargetAbs)
		}
	}

	return rep, results, health
}

func emitReport(rep Report, opts ScanOptions) {
	var output string
	var err error
	fmtName := strings.ToLower(opts.Format)
	if opts.AgentMode && (fmtName == "cli" || fmtName == "text" || fmtName == "") {
		fmtName = "agent"
	}
	switch fmtName {
	case "agent":
		output = formatAgent(rep)
	case "cli", "text":
		output = formatCLI(rep, opts.NoColor)
	case "json":
		if opts.AgentMode {
			output, err = formatCompactJSON(rep)
		} else {
			output, err = formatJSON(rep)
		}
	case "sarif":
		output, err = formatSARIF(rep)
	case "html":
		output = formatHTML(rep)
	case "md", "markdown":
		output = formatMarkdown(rep)
	default:
		fmt.Fprintf(os.Stderr, "unsupported format: %s (use cli, agent, json, sarif, html, md)\n", opts.Format)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error formatting output: %v\n", err)
		os.Exit(2)
	}

	if opts.OutFile != "" {
		if err := os.WriteFile(opts.OutFile, []byte(output), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "error writing output file: %v\n", err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "BASTION report written to %s (Grade: %s, Findings: %d, Deduped: %d)\n",
			opts.OutFile, rep.Summary.Grade, rep.Summary.TotalFindings, rep.Summary.Deduplicated)
	} else {
		fmt.Print(output)
	}
}

func main() {
	format := flag.String("format", "cli", "Output format: cli, agent, json, sarif, html, md")
	outFile := flag.String("out", "", "Write report to file instead of stdout")
	offline := flag.Bool("offline", false, "Run completely offline (skip online DB/pack downloads)")
	enginesFlag := flag.String("engines", "", "Comma-separated engines (opengrep,cppcheck,biome,oxlint,ruff,gitleaks,trivy,osv-scanner,hygiene,ls-lint,codeql,nuclei,compiler)")
	failOn := flag.String("fail-on", "none", "Exit with code 1 if findings >= severity (critical, high, medium, low, none)")
	noColor := flag.Bool("no-color", false, "Disable ANSI colors in CLI output")
	agentMode := flag.Bool("agent", false, "AI agent mode: compact, grouped, zero-ANSI output with prioritized fix plan (or compact JSON with --format json)")
	noGitignore := flag.Bool("no-gitignore", false, "Scan files normally ignored by .gitignore")
	timeout := flag.Duration("timeout", 45*time.Second, "Per-engine timeout for fast scanners (e.g. 30s, 2m)")
	listEngines := flag.Bool("list-engines", false, "List all bundled engines and exit")

	// Smart auto-config & live development watch mode
	watch := flag.Bool("watch", false, "Live dev mode: auto-rescan changed files and incrementally hot-reload .bastion.yml")
	watchShort := flag.Bool("w", false, "Shorthand for --watch")
	watchInterval := flag.Duration("watch-interval", 750*time.Millisecond, "Polling interval for --watch mode")
	initCfg := flag.Bool("init", false, "Interactively detect Vite/Python/C++/URLs and create/sync .bastion.yml")
	yes := flag.Bool("yes", false, "Auto-accept newly detected project config updates into .bastion.yml without prompting")
	yesShort := flag.Bool("y", false, "Shorthand for --yes")
	noAutoConfig := flag.Bool("no-auto-config", false, "Disable automatic project config discovery and .bastion.yml sync")

	// Long-run & enterprise opt-in flags (default `BASTION .` stays fast & zero-deps)
	longRun := flag.Bool("long", false, "Long-run full audit mode (enables --deep CodeQL + --compiler + --save-history)")
	deep := flag.Bool("deep", false, "Enable cross-file inter-procedural taint analysis via CodeQL")
	compiler := flag.Bool("compiler", false, "Enable compiler-level checks (cargo clippy, clang-tidy, osv rust call-analysis)")
	dastURL := flag.String("dast", "", "Run live DAST against URL(s) (comma-separated or @urls.txt; auto-discovers FastAPI /openapi.json)")
	dastHeader := flag.String("dast-header", "", "Custom HTTP header(s) for DAST, semicolon-separated (e.g. \"X-Admin-Key: secret;Authorization: Bearer tok\")")
	cloudK8s := flag.Bool("cloud-k8s", false, "Run Trivy Kubernetes cluster security audit against active kubeconfig context")
	saveHistory := flag.Bool("save-history", false, "Append scan snapshot to .BASTION/history.jsonl for trend charts & baselines")
	newOnly := flag.Bool("new-only", false, "SonarQube-style New Code gate: only report findings new since last baseline/git change")
	autoFix := flag.Bool("fix", false, "Auto-fix deterministic lint/style issues with Biome, Oxlint, and Ruff before scanning")
	setupEngines := flag.Bool("setup", false, "Download/refresh core cross-platform scanner engines into ~/.BASTION/bin")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `BASTION v%s — Portable SAST, DAST, SCA, Taint & Code Health Suite

Usage:
  BASTION [flags] [target-path]
  BASTION watch [target-path]

Fast Daily Mode (zero dependencies, ~2-10s):
  BASTION .                                     # Smart auto-config + fast scan
  BASTION . -agent                              # Compact, grouped digest + fix plan for AI agents
  BASTION . --watch                             # Live watch mode with targeted rescans & config hot-reload
  BASTION . --init                              # Interactive setup/sync for .bastion.yml
  BASTION . --format html --out report.html
  BASTION . --new-only --fail-on high

Long-Run Deep Audit Mode:
  BASTION . --long
  BASTION . --deep --compiler --dast http://localhost:5173 --save-history --format html --out full.html

Flags:
`, version)
		flag.PrintDefaults()
	}

	// Support flags before OR after positional target path, plus `bastion watch [path]` shorthand
	var targetArg string
	var flagArgs []string
	rawArgs := os.Args[1:]
	if len(rawArgs) > 0 && rawArgs[0] == "watch" {
		flagArgs = append(flagArgs, "--watch")
		rawArgs = rawArgs[1:]
	}
	valueFlags := map[string]bool{
		"format": true, "out": true, "engines": true, "fail-on": true,
		"dast": true, "dast-header": true, "watch-interval": true, "timeout": true,
	}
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
	if err := flag.CommandLine.Parse(flagArgs); err != nil {
		fmt.Fprintf(os.Stderr, "invalid flag: %v\n", err)
		os.Exit(2)
	}

	watchMode := *watch || *watchShort
	autoAccept := *yes || *yesShort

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
		ensureCoreEngines(binDir, rulesRoot, true)
		fmt.Println("BASTION engines ready in:", binDir)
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
			{"hygiene", "", "bastion/builtin (God-file bloat, dir crowding, deep nesting, vague/mixed naming)"},
			{"ls-lint", exeName("ls-lint"), "loeffel-io/ls-lint (Multi-language file/directory naming rules via .ls-lint.yml)"},
			{"codeql", filepath.Join("codeql", exeName("codeql")), "github/codeql-cli-binaries (--deep / --long cross-file taint tracking)"},
			{"nuclei", exeName("nuclei"), "projectdiscovery/nuclei (--dast <url> live vulnerability & API scanning)"},
			{"katana", exeName("katana"), "projectdiscovery/katana (--dast <url> JS/SPA endpoint crawler)"},
		} {
			status := "READY"
			if item[1] != "" {
				exe := filepath.Join(binDir, item[1])
				if _, err := os.Stat(exe); err != nil {
					status = "MISSING"
				}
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

	projCfg := loadProjectConfig(targetAbs)

	// Smart auto-discovery & incremental .bastion.yml sync
	if (!*noAutoConfig || *initCfg) && (!*agentMode || *initCfg) {
		isCLIFormat := strings.EqualFold(*format, "cli") || strings.EqualFold(*format, "text")
		interactive := isInteractiveTerminal() && !autoAccept && (isCLIFormat || *initCfg)
		projCfg, _ = syncProjectConfig(targetAbs, projCfg, SyncOptions{
			Interactive: interactive,
			AutoAccept:  autoAccept,
			ForceInit:   *initCfg,
			Out:         os.Stderr,
		})
		if *initCfg && !watchMode {
			fmt.Fprintln(os.Stderr, "BASTION config sync complete.")
			return
		}
	}

	opts := ScanOptions{
		TargetAbs:     targetAbs,
		BinDir:        binDir,
		RulesRoot:     rulesRoot,
		OutFile:       *outFile,
		NoColor:       *noColor || *agentMode,
		AgentMode:     *agentMode,
		UseGitignore:  !*noGitignore,
		Timeout:       *timeout,
		LongRun:       *longRun,
		Deep:          *deep,
		CloudK8s:      *cloudK8s,
		SaveHistory:   *saveHistory,
		NewOnly:       *newOnly,
		AutoFix:       *autoFix,
		AutoAccept:    autoAccept,
		NoAutoConfig:  *noAutoConfig,
		EnginesFlag:   *enginesFlag,
		ProjCfg:       projCfg,
		CLIFailOn:     *failOn,
		CLIFormat:     *format,
		CLIDastURL:    *dastURL,
		CLIDastHeader: *dastHeader,
		CLIOffline:    *offline,
		CLICompiler:   *compiler,
	}
	applyProjectConfigToOptions(&opts)

	if !opts.Offline {
		ensureCoreEngines(binDir, rulesRoot, false)
	}

	if watchMode {
		runWatchLoop(opts, *watchInterval)
		return
	}

	rep, _, _ := executeScan(opts, nil, nil, HealthMetrics{})
	emitReport(rep, opts)

	threshold := strings.ToUpper(opts.FailOn)
	if threshold != "NONE" && threshold != "" {
		minRank := sevRank(threshold)
		for _, f := range rep.Findings {
			if sevRank(f.Severity) >= minRank {
				os.Exit(1)
			}
		}
	}
}
