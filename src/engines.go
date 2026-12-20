package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var fastEngineTimeout = 45 * time.Second

type EngineResult struct {
	Status   EngineStatus
	Findings []Finding
}

func relPath(root, p string) string {
	if p == "" {
		return ""
	}
	clean := filepath.Clean(p)
	if !filepath.IsAbs(clean) {
		return filepath.ToSlash(clean)
	}
	if r, err := filepath.Rel(root, clean); err == nil && !strings.HasPrefix(r, "..") {
		return filepath.ToSlash(r)
	}
	return filepath.ToSlash(clean)
}

func runCmd(bin string, args []string, workdir string) ([]byte, []byte, error) {
	return runCmdTimeout(bin, args, workdir, 0)
}

func runCmdTimeout(bin string, args []string, workdir string, timeout time.Duration) ([]byte, []byte, error) {
	var cmd *exec.Cmd
	if timeout > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd = exec.CommandContext(ctx, bin, args...)
	} else {
		cmd = exec.Command(bin, args...)
	}
	if workdir != "" {
		cmd.Dir = workdir
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func trivyDBExists() bool {
	if cacheDir, err := os.UserCacheDir(); err == nil {
		if fileExists(filepath.Join(cacheDir, "trivy", "db", "trivy.db")) {
			return true
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		if fileExists(filepath.Join(home, ".cache", "trivy", "db", "trivy.db")) {
			return true
		}
	}
	return false
}

func normalizeSev(s string) string {
	switch strings.ToUpper(s) {
	case "CRITICAL", "ERROR":
		return "CRITICAL"
	case "HIGH", "WARNING":
		return "HIGH"
	case "MEDIUM", "PERFORMANCE", "PORTABILITY":
		return "MEDIUM"
	case "LOW", "STYLE":
		return "LOW"
	default:
		return "INFO"
	}
}

// 1. OPENGREP + OFFICIAL SEMGREP-RULES (Multi-language SAST + Taint Analysis)
func runOpengrep(binDir, rulesRoot, target string, stack StackInfo, ig *ignoreMatcher) EngineResult {
	st := EngineStatus{Name: "opengrep", Repo: "opengrep/opengrep + semgrep/semgrep-rules"}
	exe := filepath.Join(binDir, exeName("opengrep"))
	if _, err := os.Stat(exe); err != nil {
		st.Status = "skipped"
		st.Note = "opengrep.exe not found"
		return EngineResult{Status: st}
	}

	// Only load rule directories for detected languages to keep scans fast
	var langDirs []string
	addIfExists := func(sub string) {
		p := filepath.Join(rulesRoot, sub)
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			langDirs = append(langDirs, p)
		}
	}
	if stack.HasJS {
		addIfExists("javascript")
		addIfExists("typescript")
	}
	if stack.HasPython {
		addIfExists("python")
	}
	if stack.HasJava {
		addIfExists("java")
	}
	if stack.HasCCpp {
		addIfExists("c")
		addIfExists("cpp")
	}
	if stack.HasRust {
		addIfExists("rust")
	}
	if stack.HasGo {
		addIfExists("go")
	}
	if stack.HasHTML {
		addIfExists("html")
	}
	if stack.HasDepsIaC {
		addIfExists("dockerfile")
	}

	if len(langDirs) == 0 {
		st.Status = "skipped"
		st.Note = "no matching SAST language rules needed"
		return EngineResult{Status: st}
	}

	jobs := runtime.NumCPU()
	if jobs < 1 {
		jobs = 1
	}
	args := []string{"scan", "--json", "--quiet", "-j", strconv.Itoa(jobs)}
	for _, ex := range ig.skipDirNames() {
		args = append(args, "--exclude", ex)
	}
	for _, ex := range ig.skipFileNames() {
		args = append(args, "--exclude", ex)
	}
	for _, pat := range []string{"*.d.ts", "*.min.js", "*.min.css", "*.bundle.js", "*.map"} {
		args = append(args, "--exclude", pat)
	}
	for _, d := range langDirs {
		args = append(args, "--config", d)
	}
	args = append(args, target)

	start := time.Now()
	stdout, _, err := runCmdTimeout(exe, args, "", fastEngineTimeout)
	st.DurationMs = time.Since(start).Milliseconds()
	if err != nil && len(stdout) == 0 {
		st.Status = "error"
		st.Note = "opengrep timed out or failed"
		return EngineResult{Status: st}
	}

	var parsed struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
				Col  int `json:"col"`
			} `json:"start"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
				Fix      string `json:"fix"`
				Metadata struct {
					Category string `json:"category"`
					CWE      any    `json:"cwe"`
					Impact   string `json:"impact"`
				} `json:"metadata"`
			} `json:"extra"`
		} `json:"results"`
	}

	raw := bytes.TrimSpace(stdout)
	if idx := bytes.IndexByte(raw, '{'); idx >= 0 {
		raw = raw[idx:]
	}
	if len(raw) == 0 || json.Unmarshal(raw, &parsed) != nil {
		st.Status = "ok"
		return EngineResult{Status: st}
	}

	var findings []Finding
	for _, r := range parsed.Results {
		// Trim local filesystem prefix from check_id
		ruleID := r.CheckID
		if idx := strings.Index(ruleID, "semgrep-rules."); idx >= 0 {
			ruleID = ruleID[idx+len("semgrep-rules."):]
		}

		sev := "MEDIUM"
		switch strings.ToUpper(r.Extra.Severity) {
		case "ERROR":
			sev = "HIGH"
			if strings.EqualFold(r.Extra.Metadata.Impact, "HIGH") || strings.Contains(strings.ToLower(ruleID), "injection") || strings.Contains(strings.ToLower(ruleID), "xss") || strings.Contains(strings.ToLower(ruleID), "deserial") {
				sev = "CRITICAL"
			}
		case "WARNING":
			sev = "MEDIUM"
			if strings.EqualFold(r.Extra.Metadata.Impact, "HIGH") {
				sev = "HIGH"
			}
		case "INFO":
			sev = "LOW"
		}

		cat := "SECURITY"
		switch strings.ToLower(r.Extra.Metadata.Category) {
		case "security":
			cat = "SECURITY"
		case "correctness":
			cat = "BUG"
		case "performance":
			cat = "PERFORMANCE"
		case "best-practice", "maintainability":
			cat = "BEST_PRACTICE"
		}

		cwe := ""
		switch v := r.Extra.Metadata.CWE.(type) {
		case string:
			cwe = extractCWE(v)
		case []any:
			if len(v) > 0 {
				if s, ok := v[0].(string); ok {
					cwe = extractCWE(s)
				}
			}
		}

		msg := strings.TrimSpace(strings.ReplaceAll(r.Extra.Message, "\n", " "))
		findings = append(findings, Finding{
			Engine:     "opengrep",
			RuleID:     ruleID,
			Severity:   sev,
			Category:   cat,
			File:       relPath(target, r.Path),
			Line:       r.Start.Line,
			Column:     r.Start.Col,
			Message:    msg,
			Suggestion: strings.TrimSpace(r.Extra.Fix),
			CWE:        cwe,
		})
	}
	st.Status = "ok"
	st.Findings = len(findings)
	return EngineResult{Status: st, Findings: findings}
}

func extractCWE(s string) string {
	if idx := strings.Index(s, ":"); idx > 0 {
		return strings.TrimSpace(s[:idx])
	}
	return strings.TrimSpace(s)
}

// 2. CPPCHECK (Deep C/C++ Dataflow, Memory Leaks, Null-Ptr, UB without compiler)
func runCppcheck(binDir, target string, stack StackInfo, cppCompileDB string) EngineResult {
	st := EngineStatus{Name: "cppcheck", Repo: "danmar/cppcheck"}
	if !stack.HasCCpp {
		st.Status = "skipped"
		st.Note = "no C/C++ files detected"
		return EngineResult{Status: st}
	}
	exe := filepath.Join(binDir, "cppcheck", exeName("cppcheck"))
	if _, err := os.Stat(exe); err != nil {
		if sysExe, lookErr := exec.LookPath("cppcheck"); lookErr == nil {
			exe = sysExe
		} else {
			st.Status = "skipped"
			st.Note = "cppcheck not found (install cppcheck or run update-engines.ps1)"
			return EngineResult{Status: st}
		}
	}

	jobs := runtime.NumCPU()
	if jobs < 1 {
		jobs = 1
	}
	args := []string{
		"-j", strconv.Itoa(jobs),
		"--enable=warning,style,performance,portability",
		"--xml",
		"--xml-version=2",
		"--quiet",
		"--suppress=missingIncludeSystem",
	}
	if cppCompileDB != "" {
		dbFull := cppCompileDB
		if !filepath.IsAbs(dbFull) {
			dbFull = filepath.Join(target, filepath.FromSlash(cppCompileDB))
		}
		if fileExists(dbFull) {
			args = append(args, "--project="+dbFull)
		} else {
			args = append(args, target)
		}
	} else {
		args = append(args, target)
	}

	start := time.Now()
	_, stderr, _ := runCmdTimeout(exe, args, "", fastEngineTimeout)
	st.DurationMs = time.Since(start).Milliseconds()

	var parsed struct {
		Errors struct {
			List []struct {
				ID       string `xml:"id,attr"`
				Severity string `xml:"severity,attr"`
				Msg      string `xml:"msg,attr"`
				CWE      string `xml:"cwe,attr"`
				Location []struct {
					File string `xml:"file,attr"`
					Line int    `xml:"line,attr"`
					Col  int    `xml:"column,attr"`
				} `xml:"location"`
			} `xml:"error"`
		} `xml:"errors"`
	}

	if len(stderr) == 0 || xml.Unmarshal(stderr, &parsed) != nil {
		st.Status = "ok"
		return EngineResult{Status: st}
	}

	var findings []Finding
	for _, e := range parsed.Errors.List {
		if e.ID == "checkersReport" || e.ID == "normalCheckLevelMaxBranches" {
			continue
		}
		file, line, col := "", 0, 1
		if len(e.Location) > 0 {
			file = relPath(target, e.Location[0].File)
			line = e.Location[0].Line
			if e.Location[0].Col > 0 {
				col = e.Location[0].Col
			}
		}
		sev := "MEDIUM"
		cat := "BUG"
		switch strings.ToLower(e.Severity) {
		case "error":
			sev = "CRITICAL"
			cat = "SECURITY"
		case "warning":
			sev = "HIGH"
			cat = "BUG"
		case "performance":
			sev = "MEDIUM"
			cat = "PERFORMANCE"
		case "portability":
			sev = "LOW"
			cat = "BEST_PRACTICE"
		case "style", "information":
			sev = "LOW"
			cat = "BEST_PRACTICE"
		}
		cwe := ""
		if e.CWE != "" {
			cwe = "CWE-" + e.CWE
		}
		findings = append(findings, Finding{
			Engine:   "cppcheck",
			RuleID:   e.ID,
			Severity: sev,
			Category: cat,
			File:     file,
			Line:     line,
			Column:   col,
			Message:  e.Msg,
			CWE:      cwe,
		})
	}
	st.Status = "ok"
	st.Findings = len(findings)
	return EngineResult{Status: st, Findings: findings}
}

// 3. BIOME (JS, TS, JSX, TSX, Vite, CSS, JSON)
var biomeExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".jsx": true,
	".ts": true, ".mts": true, ".cts": true, ".tsx": true,
	".css": true, ".scss": true, ".json": true, ".jsonc": true,
}

func runBiome(binDir, target string, stack StackInfo, ig *ignoreMatcher) EngineResult {
	st := EngineStatus{Name: "biome", Repo: "biomejs/biome"}
	if !stack.HasJS && !stack.HasCSS && !stack.HasJSON {
		st.Status = "skipped"
		st.Note = "no JS/TS/CSS/JSON files detected"
		return EngineResult{Status: st}
	}
	exe := filepath.Join(binDir, exeName("biome"))
	if _, err := os.Stat(exe); err != nil {
		st.Status = "skipped"
		st.Note = "biome.exe not found"
		return EngineResult{Status: st}
	}

	files := collectLintableFiles(target, ig, biomeExts)
	if len(files) == 0 {
		st.Status = "skipped"
		st.Note = "no lintable JS/TS/CSS/JSON files"
		return EngineResult{Status: st}
	}

	start := time.Now()
	var findings []Finding
	const batchSize = 150
	for i := 0; i < len(files); i += batchSize {
		end := i + batchSize
		if end > len(files) {
			end = len(files)
		}
		args := append([]string{"lint", "--reporter=json", "--files-ignore-unknown=true", "--max-diagnostics=none"}, files[i:end]...)
		stdout, _, _ := runCmdTimeout(exe, args, target, fastEngineTimeout)
		findings = append(findings, parseBiomeJSON(target, stdout)...)
	}
	st.DurationMs = time.Since(start).Milliseconds()
	st.Status = "ok"
	st.Findings = len(findings)
	return EngineResult{Status: st, Findings: findings}
}

func parseBiomeJSON(target string, stdout []byte) []Finding {
	raw := bytes.TrimSpace(stdout)
	if idx := bytes.IndexByte(raw, '{'); idx >= 0 {
		raw = raw[idx:]
	}
	if idx := bytes.LastIndexByte(raw, '}'); idx >= 0 {
		raw = raw[:idx+1]
	}

	var parsed struct {
		Diagnostics []struct {
			Severity string `json:"severity"`
			Message  string `json:"message"`
			Category string `json:"category"`
			Location struct {
				Path  string `json:"path"`
				Start struct {
					Line   int `json:"line"`
					Column int `json:"column"`
				} `json:"start"`
			} `json:"location"`
			Advices []struct {
				Text string `json:"text"`
			} `json:"advices"`
		} `json:"diagnostics"`
	}

	if len(raw) == 0 || json.Unmarshal(raw, &parsed) != nil {
		return nil
	}

	var findings []Finding
	for _, d := range parsed.Diagnostics {
		lowerCat := strings.ToLower(d.Category)
		sev := "LOW"
		switch strings.ToLower(d.Severity) {
		case "fatal", "error":
			sev = "HIGH"
		case "warning":
			if strings.Contains(lowerCat, "correctness") || strings.Contains(lowerCat, "suspicious") || strings.Contains(lowerCat, "security") {
				sev = "MEDIUM"
			} else {
				sev = "LOW"
			}
		case "information", "info":
			sev = "INFO"
		}
		cat := "BEST_PRACTICE"
		switch {
		case strings.Contains(lowerCat, "security"):
			cat = "SECURITY"
			if sev == "MEDIUM" || sev == "LOW" {
				sev = "HIGH"
			}
		case strings.Contains(lowerCat, "performance"):
			cat = "PERFORMANCE"
		case strings.Contains(lowerCat, "correctness") || strings.Contains(lowerCat, "suspicious"):
			cat = "BUG"
		}
		suggestion := ""
		if len(d.Advices) > 0 {
			suggestion = d.Advices[0].Text
		}
		findings = append(findings, Finding{
			Engine:     "biome",
			RuleID:     d.Category,
			Severity:   sev,
			Category:   cat,
			File:       relPath(target, d.Location.Path),
			Line:       d.Location.Start.Line,
			Column:     d.Location.Start.Column,
			Message:    d.Message,
			Suggestion: suggestion,
		})
	}
	return findings
}

// 4. OXLINT (JS, TS, JSX, TSX, Vite, React)
func runOxlint(binDir, target string, stack StackInfo, ig *ignoreMatcher) EngineResult {
	st := EngineStatus{Name: "oxlint", Repo: "oxc-project/oxc"}
	if !stack.HasJS {
		st.Status = "skipped"
		st.Note = "no JS/TS files detected"
		return EngineResult{Status: st}
	}
	exe := filepath.Join(binDir, exeName("oxlint"))
	if _, err := os.Stat(exe); err != nil {
		st.Status = "skipped"
		st.Note = "oxlint.exe not found"
		return EngineResult{Status: st}
	}

	args := []string{"--format", "json", "-D", "correctness", "-W", "perf", "-W", "suspicious"}
	if ig != nil && ig.useGitignore {
		giPath := filepath.Join(target, ".gitignore")
		if fileExists(giPath) {
			args = append(args, "--ignore-path", giPath)
		}
	}
	for _, d := range ig.skipDirNames() {
		args = append(args, "--ignore-pattern", d+"/**")
	}
	for _, pat := range []string{"**/*.d.ts", "**/*.min.js", "**/*.bundle.js"} {
		args = append(args, "--ignore-pattern", pat)
	}
	args = append(args, ".")

	start := time.Now()
	stdout, _, _ := runCmdTimeout(exe, args, target, fastEngineTimeout)
	st.DurationMs = time.Since(start).Milliseconds()

	var parsed struct {
		Diagnostics []struct {
			Message  string `json:"message"`
			Code     string `json:"code"`
			Severity string `json:"severity"`
			Help     string `json:"help"`
			Filename string `json:"filename"`
			Labels   []struct {
				Span struct {
					Line   int `json:"line"`
					Column int `json:"column"`
				} `json:"span"`
			} `json:"labels"`
		} `json:"diagnostics"`
	}

	raw := bytes.TrimSpace(stdout)
	if len(raw) == 0 || json.Unmarshal(raw, &parsed) != nil {
		st.Status = "ok"
		return EngineResult{Status: st}
	}

	var findings []Finding
	for _, d := range parsed.Diagnostics {
		rel := relPath(target, d.Filename)
		if (ig != nil && ig.shouldIgnore(rel, false)) || isGeneratedOrMinified(rel) {
			continue
		}
		lowerCode := strings.ToLower(d.Code)
		sev := "MEDIUM"
		if strings.EqualFold(d.Severity, "error") {
			sev = "HIGH"
		} else if strings.Contains(lowerCode, "no-array-sort") || strings.Contains(lowerCode, "no-underscore-dangle") || strings.Contains(lowerCode, "consistent-function-scoping") {
			sev = "LOW"
		}
		cat := "BEST_PRACTICE"
		switch {
		case strings.Contains(lowerCode, "eval") || strings.Contains(lowerCode, "script") || strings.Contains(lowerCode, "security"):
			cat = "SECURITY"
			sev = "HIGH"
		case strings.Contains(lowerCode, "perf") || strings.Contains(lowerCode, "map-spread") || strings.Contains(lowerCode, "await-in-loop"):
			cat = "PERFORMANCE"
		case strings.Contains(lowerCode, "unused") || strings.Contains(lowerCode, "undef") || strings.Contains(lowerCode, "eqeqeq"):
			cat = "BUG"
		}
		line, col := 0, 0
		if len(d.Labels) > 0 {
			line = d.Labels[0].Span.Line
			col = d.Labels[0].Span.Column
		}
		findings = append(findings, Finding{
			Engine:     "oxlint",
			RuleID:     d.Code,
			Severity:   sev,
			Category:   cat,
			File:       rel,
			Line:       line,
			Column:     col,
			Message:    d.Message,
			Suggestion: d.Help,
		})
	}
	st.Status = "ok"
	st.Findings = len(findings)
	return EngineResult{Status: st, Findings: findings}
}

// 5. RUFF (Python: Security S, Perf PERF, Bugs B/F, Complexity C90, Best Practices E/W/UP/SIM)
func runRuff(binDir, target string, stack StackInfo) EngineResult {
	st := EngineStatus{Name: "ruff", Repo: "astral-sh/ruff"}
	if !stack.HasPython {
		st.Status = "skipped"
		st.Note = "no Python files detected"
		return EngineResult{Status: st}
	}
	exe := filepath.Join(binDir, exeName("ruff"))
	if _, err := os.Stat(exe); err != nil {
		st.Status = "skipped"
		st.Note = "ruff.exe not found"
		return EngineResult{Status: st}
	}

	start := time.Now()
	stdout, _, _ := runCmdTimeout(exe, []string{
		"check",
		"--output-format", "json",
		"--select", "E,W,F,B,S,PERF,C90,UP,SIM",
		target,
	}, "", fastEngineTimeout)
	st.DurationMs = time.Since(start).Milliseconds()

	var items []struct {
		Code     string `json:"code"`
		Filename string `json:"filename"`
		Message  string `json:"message"`
		Location struct {
			Row    int `json:"row"`
			Column int `json:"column"`
		} `json:"location"`
		Fix *struct {
			Message string `json:"message"`
		} `json:"fix"`
	}

	raw := bytes.TrimSpace(stdout)
	if len(raw) == 0 || json.Unmarshal(raw, &items) != nil {
		st.Status = "ok"
		return EngineResult{Status: st}
	}

	var findings []Finding
	for _, it := range items {
		sev := "MEDIUM"
		cat := "BEST_PRACTICE"
		code := it.Code
		switch {
		case strings.HasPrefix(code, "S"):
			cat = "SECURITY"
			sev = "HIGH"
			if code == "S307" || code == "S301" || code == "S602" || code == "S605" || code == "S506" {
				sev = "CRITICAL"
			}
		case strings.HasPrefix(code, "PERF"):
			cat = "PERFORMANCE"
			sev = "MEDIUM"
		case strings.HasPrefix(code, "F") || strings.HasPrefix(code, "B"):
			cat = "BUG"
			sev = "MEDIUM"
		case strings.HasPrefix(code, "C90"):
			cat = "PERFORMANCE"
			sev = "LOW"
		case strings.HasPrefix(code, "W") || strings.HasPrefix(code, "E") || strings.HasPrefix(code, "UP") || strings.HasPrefix(code, "SIM"):
			cat = "BEST_PRACTICE"
			sev = "LOW"
		}
		sugg := ""
		if it.Fix != nil {
			sugg = it.Fix.Message
		}
		findings = append(findings, Finding{
			Engine:     "ruff",
			RuleID:     code,
			Severity:   sev,
			Category:   cat,
			File:       relPath(target, it.Filename),
			Line:       it.Location.Row,
			Column:     it.Location.Column,
			Message:    it.Message,
			Suggestion: sugg,
		})
	}
	st.Status = "ok"
	st.Findings = len(findings)
	return EngineResult{Status: st, Findings: findings}
}

// 6. GITLEAKS (Secrets & Credentials across all files)
func runGitleaks(binDir, target string, ig *ignoreMatcher) EngineResult {
	st := EngineStatus{Name: "gitleaks", Repo: "gitleaks/gitleaks"}
	exe := filepath.Join(binDir, exeName("gitleaks"))
	if _, err := os.Stat(exe); err != nil {
		st.Status = "skipped"
		st.Note = "gitleaks.exe not found"
		return EngineResult{Status: st}
	}

	tmpFile, err := os.CreateTemp("", "bastion-gitleaks-*.json")
	if err != nil {
		st.Status = "error"
		st.Note = err.Error()
		return EngineResult{Status: st}
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	start := time.Now()
	_, _, _ = runCmdTimeout(exe, []string{"dir", target, "--report-format", "json", "--report-path", tmpPath, "--no-banner"}, "", fastEngineTimeout)
	st.DurationMs = time.Since(start).Milliseconds()

	data, err := os.ReadFile(tmpPath)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		st.Status = "ok"
		return EngineResult{Status: st}
	}

	var leaks []struct {
		RuleID      string `json:"RuleID"`
		Description string `json:"Description"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
		StartColumn int    `json:"StartColumn"`
	}
	if json.Unmarshal(data, &leaks) != nil {
		st.Status = "ok"
		return EngineResult{Status: st}
	}

	var findings []Finding
	skippedIgnored := 0
	for _, l := range leaks {
		rel := relPath(target, l.File)
		if ig != nil && ig.shouldIgnore(rel, false) {
			skippedIgnored++
			continue
		}
		findings = append(findings, Finding{
			Engine:     "gitleaks",
			RuleID:     l.RuleID,
			Severity:   "CRITICAL",
			Category:   "SECRET",
			File:       rel,
			Line:       l.StartLine,
			Column:     l.StartColumn,
			Message:    fmt.Sprintf("Hardcoded secret detected: %s", l.Description),
			Suggestion: "Revoke this credential immediately and move it to a secure secret manager or environment variable.",
			CWE:        "CWE-798",
		})
	}
	st.Status = "ok"
	st.Findings = len(findings)
	if skippedIgnored > 0 {
		st.Note = fmt.Sprintf("skipped %d gitignored/excluded secret match(es); pass --no-gitignore to include", skippedIgnored)
	}
	return EngineResult{Status: st, Findings: findings}
}

// 7. TRIVY (SCA Dependencies / CVEs + IaC Misconfigurations)
func runTrivy(binDir, target string, stack StackInfo, offline bool, ig *ignoreMatcher) EngineResult {
	st := EngineStatus{Name: "trivy", Repo: "aquasecurity/trivy"}
	if !stack.HasDepsIaC {
		st.Status = "skipped"
		st.Note = "no lockfiles or IaC manifests detected"
		return EngineResult{Status: st}
	}
	exe := filepath.Join(binDir, exeName("trivy"))
	if _, err := os.Stat(exe); err != nil {
		st.Status = "skipped"
		st.Note = "trivy.exe not found"
		return EngineResult{Status: st}
	}

	args := []string{"fs", "--scanners", "vuln,misconfig", "--format", "json", "--quiet", "--timeout", fastEngineTimeout.String()}
	if skipDirs := ig.skipDirNames(); len(skipDirs) > 0 {
		args = append(args, "--skip-dirs", strings.Join(skipDirs, ","))
	}
	if skipFiles := ig.skipFileNames(); len(skipFiles) > 0 {
		args = append(args, "--skip-files", strings.Join(skipFiles, ","))
	}
	if offline {
		args = append(args, "--offline-scan", "--skip-db-update", "--skip-check-update")
	} else if trivyDBExists() {
		args = append(args, "--skip-db-update", "--skip-check-update")
	}
	args = append(args, target)

	start := time.Now()
	stdout, _, err := runCmdTimeout(exe, args, "", fastEngineTimeout+5*time.Second)
	st.DurationMs = time.Since(start).Milliseconds()
	if err != nil && len(bytes.TrimSpace(stdout)) == 0 {
		st.Status = "error"
		st.Note = "trivy timed out or failed (try --offline or --timeout)"
		return EngineResult{Status: st}
	}

	var parsed struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
				Severity         string `json:"Severity"`
				Title            string `json:"Title"`
			} `json:"Vulnerabilities"`
			Misconfigurations []struct {
				ID            string `json:"ID"`
				Title         string `json:"Title"`
				Message       string `json:"Message"`
				Resolution    string `json:"Resolution"`
				Severity      string `json:"Severity"`
				CauseMetadata struct {
					StartLine int `json:"StartLine"`
				} `json:"CauseMetadata"`
			} `json:"Misconfigurations"`
		} `json:"Results"`
	}

	raw := bytes.TrimSpace(stdout)
	if len(raw) == 0 || json.Unmarshal(raw, &parsed) != nil {
		st.Status = "ok"
		return EngineResult{Status: st}
	}

	var findings []Finding
	for _, res := range parsed.Results {
		for _, v := range res.Vulnerabilities {
			sev := normalizeSev(v.Severity)
			sugg := ""
			if v.FixedVersion != "" {
				sugg = fmt.Sprintf("Upgrade %s from %s to %s", v.PkgName, v.InstalledVersion, v.FixedVersion)
			}
			msg := v.Title
			if msg == "" {
				msg = fmt.Sprintf("Vulnerable package %s@%s", v.PkgName, v.InstalledVersion)
			}
			findings = append(findings, Finding{
				Engine:     "trivy",
				RuleID:     v.VulnerabilityID,
				Severity:   sev,
				Category:   "VULNERABILITY",
				File:       relPath(target, res.Target),
				Line:       1,
				Column:     1,
				Message:    fmt.Sprintf("[%s@%s] %s", v.PkgName, v.InstalledVersion, msg),
				Suggestion: sugg,
			})
		}
		for _, m := range res.Misconfigurations {
			sev := normalizeSev(m.Severity)
			msg := m.Message
			if msg == "" {
				msg = m.Title
			}
			findings = append(findings, Finding{
				Engine:     "trivy",
				RuleID:     m.ID,
				Severity:   sev,
				Category:   "SECURITY",
				File:       relPath(target, res.Target),
				Line:       m.CauseMetadata.StartLine,
				Column:     1,
				Message:    msg,
				Suggestion: m.Resolution,
			})
		}
	}
	st.Status = "ok"
	st.Findings = len(findings)
	return EngineResult{Status: st, Findings: findings}
}

// 8. OSV-SCANNER (Google OSV CVEs + Supply-Chain Malware + Call Analysis)
func runOSVScanner(binDir, target string, stack StackInfo, offline, compilerMode bool) EngineResult {
	st := EngineStatus{Name: "osv-scanner", Repo: "google/osv-scanner"}
	if offline {
		st.Status = "skipped"
		st.Note = "skipped in --offline mode"
		return EngineResult{Status: st}
	}
	if !stack.HasDepsIaC {
		st.Status = "skipped"
		st.Note = "no dependency lockfiles detected"
		return EngineResult{Status: st}
	}
	exe := filepath.Join(binDir, exeName("osv-scanner"))
	if _, err := os.Stat(exe); err != nil {
		st.Status = "skipped"
		st.Note = "osv-scanner.exe not found"
		return EngineResult{Status: st}
	}

	args := []string{"scan", "source", "--format", "json"}
	if stack.HasGo && compilerMode && stack.HasRust {
		args = append(args, "--call-analysis=go,rust")
	} else if stack.HasGo {
		args = append(args, "--call-analysis=go")
	} else if compilerMode && stack.HasRust {
		args = append(args, "--call-analysis=rust")
	}
	args = append(args, "-r", target)

	start := time.Now()
	stdout, _, _ := runCmdTimeout(exe, args, "", fastEngineTimeout)
	st.DurationMs = time.Since(start).Milliseconds()

	var parsed struct {
		Results []struct {
			Source struct {
				Path string `json:"path"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID               string `json:"id"`
					Summary          string `json:"summary"`
					DatabaseSpecific struct {
						Severity string `json:"severity"`
					} `json:"database_specific"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}

	raw := bytes.TrimSpace(stdout)
	if idx := bytes.IndexByte(raw, '{'); idx >= 0 {
		raw = raw[idx:]
	}
	if len(raw) == 0 || json.Unmarshal(raw, &parsed) != nil {
		st.Status = "ok"
		return EngineResult{Status: st}
	}

	var findings []Finding
	for _, res := range parsed.Results {
		for _, pkg := range res.Packages {
			for _, v := range pkg.Vulnerabilities {
				sev := normalizeSev(v.DatabaseSpecific.Severity)
				if strings.HasPrefix(v.ID, "MAL-") {
					sev = "CRITICAL"
				}
				msg := v.Summary
				if msg == "" {
					msg = "Known vulnerability or malicious package in OSV database"
				}
				findings = append(findings, Finding{
					Engine:   "osv-scanner",
					RuleID:   v.ID,
					Severity: sev,
					Category: "VULNERABILITY",
					File:     relPath(target, res.Source.Path),
					Line:     1,
					Column:   1,
					Message:  fmt.Sprintf("[%s@%s] %s", pkg.Package.Name, pkg.Package.Version, msg),
				})
			}
		}
	}
	st.Status = "ok"
	st.Findings = len(findings)
	return EngineResult{Status: st, Findings: findings}
}
