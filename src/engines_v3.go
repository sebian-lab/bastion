package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// 9. CODEQL (Cross-File / Inter-Procedural Taint Analysis via --deep or --long)
func runCodeQL(binDir, target string, stack StackInfo, offline bool) EngineResult {
	st := EngineStatus{Name: "codeql", Repo: "github/codeql-cli-binaries"}
	exe := filepath.Join(binDir, "codeql", exeName("codeql"))
	if _, err := os.Stat(exe); err != nil {
		st.Status = "skipped"
		st.Note = "codeql.exe not found (run update-engines.ps1 -IncludeCodeQL)"
		return EngineResult{Status: st}
	}

	type langPack struct {
		lang string
		pack string
	}
	var targets []langPack
	if stack.HasJS {
		targets = append(targets, langPack{"javascript", "codeql/javascript-queries"})
	}
	if stack.HasPython {
		targets = append(targets, langPack{"python", "codeql/python-queries"})
	}
	if stack.HasJava {
		targets = append(targets, langPack{"java", "codeql/java-queries"})
	}
	if stack.HasGo {
		targets = append(targets, langPack{"go", "codeql/go-queries"})
	}
	if stack.HasRust {
		targets = append(targets, langPack{"rust", "codeql/rust-queries"})
	}
	if len(targets) == 0 {
		st.Status = "skipped"
		st.Note = "no CodeQL build-mode=none languages detected"
		return EngineResult{Status: st}
	}

	tmpDir, err := os.MkdirTemp("", "BASTION-codeql-*")
	if err != nil {
		st.Status = "error"
		st.Note = err.Error()
		return EngineResult{Status: st}
	}
	defer os.RemoveAll(tmpDir)

	start := time.Now()
	var findings []Finding
	var analyzedLangs []string
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, lp := range targets {
		lp := lp
		wg.Add(1)
		go func() {
			defer wg.Done()
			dbDir := filepath.Join(tmpDir, "db-"+lp.lang)
			sarifOut := filepath.Join(tmpDir, lp.lang+".sarif")

			_, _, createErr := runCmd(exe, []string{
				"database", "create", dbDir,
				"--source-root=" + target,
				"--language=" + lp.lang,
				"--build-mode=none",
				"--overwrite",
			}, "")
			if createErr != nil {
				return
			}

			analyzeArgs := []string{
				"database", "analyze", dbDir, lp.pack,
				"--format=sarif-latest",
				"--output=" + sarifOut,
			}
			if !offline {
				analyzeArgs = append(analyzeArgs, "--download")
			}
			_, _, analyzeErr := runCmd(exe, analyzeArgs, "")
			if analyzeErr != nil {
				return
			}

			var langFindings []Finding
			if data, err := os.ReadFile(sarifOut); err == nil {
				langFindings = parseCodeQLSARIF(target, data)
			}
			mu.Lock()
			analyzedLangs = append(analyzedLangs, lp.lang)
			findings = append(findings, langFindings...)
			mu.Unlock()
		}()
	}
	wg.Wait()

	st.DurationMs = time.Since(start).Milliseconds()
	if len(analyzedLangs) == 0 {
		st.Status = "error"
		st.Note = "CodeQL database analyze failed (if offline, pre-download packs via codeql pack download)"
		return EngineResult{Status: st}
	}
	st.Status = "ok"
	st.Findings = len(findings)
	st.Note = fmt.Sprintf("analyzed %s", strings.Join(analyzedLangs, ","))
	return EngineResult{Status: st, Findings: findings}
}

func parseCodeQLSARIF(target string, data []byte) []Finding {
	type sarifRule struct {
		ID         string `json:"id"`
		Properties struct {
			Tags            []string `json:"tags"`
			ProblemSeverity string   `json:"problem.severity"`
		} `json:"properties"`
	}
	var sarif struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []sarifRule `json:"rules"`
				} `json:"driver"`
				Extensions []struct {
					Rules []sarifRule `json:"rules"`
				} `json:"extensions"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine   int `json:"startLine"`
							StartColumn int `json:"startColumn"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				CodeFlows []struct {
					ThreadFlows []struct {
						Locations []struct {
							Location struct {
								PhysicalLocation struct {
									ArtifactLocation struct {
										URI string `json:"uri"`
									} `json:"artifactLocation"`
									Region struct {
										StartLine int `json:"startLine"`
									} `json:"region"`
								} `json:"physicalLocation"`
							} `json:"location"`
						} `json:"locations"`
					} `json:"threadFlows"`
				} `json:"codeFlows"`
			} `json:"results"`
		} `json:"runs"`
	}

	if json.Unmarshal(data, &sarif) != nil {
		return nil
	}

	var out []Finding
	for _, run := range sarif.Runs {
		ruleCWE := make(map[string]string)
		ruleSev := make(map[string]string)
		allRules := append([]sarifRule{}, run.Tool.Driver.Rules...)
		for _, ext := range run.Tool.Extensions {
			allRules = append(allRules, ext.Rules...)
		}
		for _, r := range allRules {
			ruleSev[r.ID] = r.Properties.ProblemSeverity
			for _, tag := range r.Properties.Tags {
				lower := strings.ToLower(tag)
				if strings.Contains(lower, "cwe-") {
					parts := strings.Split(tag, "/")
					ruleCWE[r.ID] = strings.ToUpper(parts[len(parts)-1])
					break
				}
			}
		}

		for _, res := range run.Results {
			file, line, col := "", 1, 1
			if len(res.Locations) > 0 {
				pl := res.Locations[0].PhysicalLocation
				file = relPath(target, strings.TrimPrefix(pl.ArtifactLocation.URI, "file:///"))
				if pl.Region.StartLine > 0 {
					line = pl.Region.StartLine
				}
				if pl.Region.StartColumn > 0 {
					col = pl.Region.StartColumn
				}
			}

			sev := "MEDIUM"
			switch strings.ToLower(res.Level) {
			case "error":
				sev = "CRITICAL"
			case "warning":
				sev = "HIGH"
			case "note":
				sev = "LOW"
			}
			if ps := strings.ToLower(ruleSev[res.RuleID]); ps == "recommendation" && sev == "MEDIUM" {
				sev = "LOW"
			}

			flowStr := ""
			if len(res.CodeFlows) > 0 && len(res.CodeFlows[0].ThreadFlows) > 0 {
				locs := res.CodeFlows[0].ThreadFlows[0].Locations
				if len(locs) >= 2 {
					first := locs[0].Location.PhysicalLocation
					last := locs[len(locs)-1].Location.PhysicalLocation
					f1 := relPath(target, strings.TrimPrefix(first.ArtifactLocation.URI, "file:///"))
					f2 := relPath(target, strings.TrimPrefix(last.ArtifactLocation.URI, "file:///"))
					flowStr = fmt.Sprintf("%s:%d -> ... -> %s:%d (%d steps)", f1, first.Region.StartLine, f2, last.Region.StartLine, len(locs))
				}
			}

			out = append(out, Finding{
				Engine:   "codeql",
				RuleID:   res.RuleID,
				Severity: sev,
				Category: "SECURITY",
				File:     file,
				Line:     line,
				Column:   col,
				Message:  strings.TrimSpace(res.Message.Text),
				CWE:      ruleCWE[res.RuleID],
				Dataflow: flowStr,
			})
		}
	}
	return out
}

// 10. LIVE DAST (Multi-Endpoint + OpenAPI Discovery + Katana Crawler + Nuclei via --dast)
func fetchOpenAPIPaths(baseOrigin string, headers []string) []string {
	client := &http.Client{Timeout: 3 * time.Second}
	candidates := []string{"/openapi.json", "/api/openapi.json", "/swagger.json", "/v1/openapi.json"}
	var discovered []string

	for _, suffix := range candidates {
		req, err := http.NewRequest("GET", baseOrigin+suffix, nil)
		if err != nil {
			continue
		}
		for _, h := range headers {
			if kv := strings.SplitN(h, ":", 2); len(kv) == 2 {
				req.Header.Set(strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1]))
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			continue
		}
		var doc struct {
			Paths map[string]any `json:"paths"`
		}
		if json.Unmarshal(body, &doc) == nil && len(doc.Paths) > 0 {
			reParam := regexp.MustCompile(`\{[^}]+\}`)
			for p := range doc.Paths {
				clean := reParam.ReplaceAllString(p, "1")
				if !strings.HasPrefix(clean, "/") {
					clean = "/" + clean
				}
				discovered = append(discovered, baseOrigin+clean)
			}
			break
		}
	}
	return discovered
}

func parseDastTargets(dastSpec string) []string {
	var seeds []string
	for _, part := range strings.Split(dastSpec, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "@") {
			if data, err := os.ReadFile(strings.TrimPrefix(p, "@")); err == nil {
				sc := bufio.NewScanner(bytes.NewReader(data))
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					if line != "" && !strings.HasPrefix(line, "#") {
						seeds = append(seeds, line)
					}
				}
			}
		} else {
			seeds = append(seeds, p)
		}
	}
	return seeds
}

func runDAST(binDir, dastSpec string, headers []string, deepDAST bool) EngineResult {
	st := EngineStatus{Name: "nuclei+katana", Repo: "projectdiscovery/nuclei + katana"}
	if dastSpec == "" {
		st.Status = "skipped"
		st.Note = "pass --dast <url1,url2> to enable live DAST"
		return EngineResult{Status: st}
	}
	nucleiExe := filepath.Join(binDir, exeName("nuclei"))
	if _, err := os.Stat(nucleiExe); err != nil {
		st.Status = "skipped"
		st.Note = "nuclei.exe not found"
		return EngineResult{Status: st}
	}

	seeds := parseDastTargets(dastSpec)
	if len(seeds) == 0 {
		st.Status = "skipped"
		st.Note = "no valid DAST URLs provided"
		return EngineResult{Status: st}
	}

	tmpDir, err := os.MkdirTemp("", "BASTION-dast-*")
	if err != nil {
		st.Status = "error"
		st.Note = err.Error()
		return EngineResult{Status: st}
	}
	defer os.RemoveAll(tmpDir)

	start := time.Now()
	urlMap := make(map[string]bool)
	seenOrigins := make(map[string]bool)
	var origins []string

	for _, s := range seeds {
		urlMap[s] = true
		if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
			origin := u.Scheme + "://" + u.Host
			if !seenOrigins[origin] {
				seenOrigins[origin] = true
				origins = append(origins, origin)
			}
		}
	}

	// Run OpenAPI discovery and Katana SPA crawling concurrently across all origins & seeds.
	var urlMu sync.Mutex
	var discWG sync.WaitGroup

	for _, origin := range origins {
		origin := origin
		discWG.Add(1)
		go func() {
			defer discWG.Done()
			discovered := fetchOpenAPIPaths(origin, headers)
			if len(discovered) == 0 {
				return
			}
			urlMu.Lock()
			for _, apiURL := range discovered {
				if len(urlMap) >= 100 {
					break
				}
				urlMap[apiURL] = true
			}
			urlMu.Unlock()
		}()
	}

	katanaExe := filepath.Join(binDir, exeName("katana"))
	if _, err := os.Stat(katanaExe); err == nil {
		for _, s := range seeds {
			s := s
			discWG.Add(1)
			go func() {
				defer discWG.Done()
				kArgs := []string{
					"-u", s, "-jc", "-silent", "-d", "2", "-ct", "10s",
					"-ef", "png,jpg,jpeg,gif,css,svg,woff,woff2,ico",
				}
				for _, h := range headers {
					kArgs = append(kArgs, "-H", h)
				}
				kOut, _, _ := runCmd(katanaExe, kArgs, "")
				sc := bufio.NewScanner(bytes.NewReader(kOut))
				urlMu.Lock()
				for sc.Scan() {
					u := strings.TrimSpace(sc.Text())
					if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
						urlMap[u] = true
						if len(urlMap) >= 100 {
							break
						}
					}
				}
				urlMu.Unlock()
			}()
		}
	}
	discWG.Wait()

	urlsFile := filepath.Join(tmpDir, "urls.txt")
	var urlLines []string
	for u := range urlMap {
		urlLines = append(urlLines, u)
		if len(urlLines) >= 100 {
			break
		}
	}
	_ = os.WriteFile(urlsFile, []byte(strings.Join(urlLines, "\n")+"\n"), 0644)

	// Run Nuclei web/API vulnerability & misconfig templates against all endpoints
	jsonlOut := filepath.Join(tmpDir, "nuclei.jsonl")
	nArgs := []string{
		"-l", urlsFile,
		"-etags", "dos,fuzz,headless,bruteforce",
		"-timeout", "5",
		"-mhe", "10",
		"-jsonl",
		"-silent",
		"-jle", jsonlOut,
	}
	if deepDAST {
		nArgs = append(nArgs, "-tags", "misconfig,exposure,headers,cve,xss,sqli,ssrf,lfi,rce")
	} else {
		nArgs = append(nArgs, "-as", "-t", "http/misconfiguration/http-missing-security-headers.yaml", "-t", "http/exposures/configs/")
	}
	for _, h := range headers {
		nArgs = append(nArgs, "-H", h)
	}
	_, _, _ = runCmd(nucleiExe, nArgs, "")
	st.DurationMs = time.Since(start).Milliseconds()

	data, err := os.ReadFile(jsonlOut)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		st.Status = "ok"
		st.Note = fmt.Sprintf("probed %d endpoint(s) from %d seed(s)", len(urlLines), len(seeds))
		return EngineResult{Status: st}
	}

	var findings []Finding
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var item struct {
			TemplateID string `json:"template-id"`
			MatchedAt  string `json:"matched-at"`
			Info       struct {
				Name           string `json:"name"`
				Severity       string `json:"severity"`
				Description    string `json:"description"`
				Classification struct {
					CWEID []string `json:"cwe-id"`
				} `json:"classification"`
			} `json:"info"`
		}
		if json.Unmarshal([]byte(line), &item) != nil {
			continue
		}
		cwe := ""
		if len(item.Info.Classification.CWEID) > 0 {
			cwe = strings.ToUpper(item.Info.Classification.CWEID[0])
		}
		msg := item.Info.Name
		if item.Info.Description != "" {
			msg += ": " + strings.TrimSpace(strings.ReplaceAll(item.Info.Description, "\n", " "))
		}
		findings = append(findings, Finding{
			Engine:   "nuclei",
			RuleID:   item.TemplateID,
			Severity: normalizeSev(item.Info.Severity),
			Category: "DAST",
			File:     item.MatchedAt,
			Line:     1,
			Column:   1,
			Message:  msg,
			CWE:      cwe,
		})
	}
	st.Status = "ok"
	st.Findings = len(findings)
	st.Note = fmt.Sprintf("probed %d endpoint(s) from %d seed(s)", len(urlLines), len(seeds))
	return EngineResult{Status: st, Findings: findings}
}

// 11. COMPILER-LEVEL CHECKS (cargo clippy + clang-tidy via --compiler or --long)
var reClangTidy = regexp.MustCompile(`^(.+?):(\d+):(\d+):\s+(warning|error):\s+(.+?)\s+\[([^\]]+)\]$`)

func runCompilerChecks(target string, stack StackInfo, cppCompileDB string) EngineResult {
	st := EngineStatus{Name: "compiler", Repo: "rust-lang/rust-clippy + llvm/clang-tidy"}
	if !stack.HasRust && !stack.HasCCpp {
		st.Status = "skipped"
		st.Note = "no Rust or C/C++ files detected"
		return EngineResult{Status: st}
	}

	start := time.Now()
	var findings []Finding
	var ran []string
	var mu sync.Mutex
	var compWG sync.WaitGroup

	// Rust: cargo clippy (runs concurrently with clang-tidy)
	if stack.HasRust {
		if _, err := os.Stat(filepath.Join(target, "Cargo.toml")); err == nil {
			if cargoExe, err := exec.LookPath("cargo"); err == nil {
				compWG.Add(1)
				go func() {
					defer compWG.Done()
					stdout, _, _ := runCmd(cargoExe, []string{"clippy", "--all-targets", "--message-format=json"}, target)
					var rustFindings []Finding
					sc := bufio.NewScanner(bytes.NewReader(stdout))
					sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
					for sc.Scan() {
						var msg struct {
							Reason  string `json:"reason"`
							Message struct {
								Message string `json:"message"`
								Level   string `json:"level"`
								Code    *struct {
									Code string `json:"code"`
								} `json:"code"`
								Spans []struct {
									FileName    string `json:"file_name"`
									LineStart   int    `json:"line_start"`
									ColumnStart int    `json:"column_start"`
									IsPrimary   bool   `json:"is_primary"`
								} `json:"spans"`
							} `json:"message"`
						}
						if json.Unmarshal(sc.Bytes(), &msg) != nil || msg.Reason != "compiler-message" {
							continue
						}
						if msg.Message.Level != "warning" && msg.Message.Level != "error" {
							continue
						}
						rule := "clippy"
						if msg.Message.Code != nil && msg.Message.Code.Code != "" {
							rule = msg.Message.Code.Code
						}
						file, line, col := "", 1, 1
						for _, sp := range msg.Message.Spans {
							if sp.IsPrimary || file == "" {
								file = relPath(target, sp.FileName)
								line = sp.LineStart
								col = sp.ColumnStart
							}
						}
						sev := "MEDIUM"
						if msg.Message.Level == "error" {
							sev = "HIGH"
						}
						rustFindings = append(rustFindings, Finding{
							Engine:   "clippy",
							RuleID:   rule,
							Severity: sev,
							Category: "BUG",
							File:     file,
							Line:     line,
							Column:   col,
							Message:  msg.Message.Message,
						})
					}
					mu.Lock()
					ran = append(ran, "clippy")
					findings = append(findings, rustFindings...)
					mu.Unlock()
				}()
			}
		}
	}

	// C/C++: clang-tidy if compile_commands.json exists (parallel worker pool across files)
	if stack.HasCCpp {
		compileDBPath := ""
		if cppCompileDB != "" {
			cand := cppCompileDB
			if !filepath.IsAbs(cand) {
				cand = filepath.Join(target, filepath.FromSlash(cppCompileDB))
			}
			if fileExists(cand) {
				compileDBPath = cand
			}
		}
		if compileDBPath == "" {
			for _, rel := range []string{"compile_commands.json", "build/compile_commands.json", "cmake-build-debug/compile_commands.json"} {
				cand := filepath.Join(target, filepath.FromSlash(rel))
				if fileExists(cand) {
					compileDBPath = cand
					break
				}
			}
		}
		if compileDBPath != "" {
			if ctExe, err := exec.LookPath("clang-tidy"); err == nil {
				var cppFiles []string
				_ = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
					if err != nil || d.IsDir() {
						if d != nil && d.IsDir() && p != target && ignoredDirs[d.Name()] {
							return filepath.SkipDir
						}
						return nil
					}
					ext := strings.ToLower(filepath.Ext(d.Name()))
					if ext == ".c" || ext == ".cpp" || ext == ".cc" || ext == ".cxx" {
						cppFiles = append(cppFiles, p)
					}
					return nil
				})
				if len(cppFiles) > 0 {
					compWG.Add(1)
					go func() {
						defer compWG.Done()
						dbDir := filepath.Dir(compileDBPath)
						workers := runtime.NumCPU()
						if workers < 1 {
							workers = 1
						}
						if workers > len(cppFiles) {
							workers = len(cppFiles)
						}
						jobsCh := make(chan string, len(cppFiles))
						for _, f := range cppFiles {
							jobsCh <- f
						}
						close(jobsCh)

						var ctWG sync.WaitGroup
						var ctMu sync.Mutex
						var cppFindings []Finding
						for w := 0; w < workers; w++ {
							ctWG.Add(1)
							go func() {
								defer ctWG.Done()
								for srcFile := range jobsCh {
									stdout, _, _ := runCmd(ctExe, []string{"-p", dbDir, srcFile}, target)
									sc := bufio.NewScanner(bytes.NewReader(stdout))
									var local []Finding
									for sc.Scan() {
										if m := reClangTidy.FindStringSubmatch(sc.Text()); len(m) == 7 {
											var ln, cl int
											_, _ = fmt.Sscanf(m[2], "%d", &ln)
											_, _ = fmt.Sscanf(m[3], "%d", &cl)
											sev := "MEDIUM"
											if m[4] == "error" {
												sev = "HIGH"
											}
											local = append(local, Finding{
												Engine:   "clang-tidy",
												RuleID:   m[6],
												Severity: sev,
												Category: "BUG",
												File:     relPath(target, m[1]),
												Line:     ln,
												Column:   cl,
												Message:  m[5],
											})
										}
									}
									if len(local) > 0 {
										ctMu.Lock()
										cppFindings = append(cppFindings, local...)
										ctMu.Unlock()
									}
								}
							}()
						}
						ctWG.Wait()
						mu.Lock()
						ran = append(ran, "clang-tidy")
						findings = append(findings, cppFindings...)
						mu.Unlock()
					}()
				}
			}
		}
	}
	compWG.Wait()

	st.DurationMs = time.Since(start).Milliseconds()
	if len(ran) == 0 {
		st.Status = "skipped"
		st.Note = "requires Cargo.toml+cargo or compile_commands.json+clang-tidy"
		return EngineResult{Status: st}
	}
	st.Status = "ok"
	st.Findings = len(findings)
	st.Note = strings.Join(ran, ", ")
	return EngineResult{Status: st, Findings: findings}
}

// 12. TRIVY KUBERNETES CLUSTER AUDIT (--cloud-k8s)
func runTrivyK8s(binDir string) EngineResult {
	st := EngineStatus{Name: "trivy-k8s", Repo: "aquasecurity/trivy"}
	exe := filepath.Join(binDir, exeName("trivy"))
	if _, err := os.Stat(exe); err != nil {
		st.Status = "skipped"
		st.Note = "trivy.exe not found"
		return EngineResult{Status: st}
	}
	start := time.Now()
	stdout, _, err := runCmd(exe, []string{"kubernetes", "--format", "json", "--quiet"}, "")
	st.DurationMs = time.Since(start).Milliseconds()
	if err != nil && len(stdout) == 0 {
		st.Status = "error"
		st.Note = "failed to query active Kubernetes context"
		return EngineResult{Status: st}
	}
	var parsed struct {
		Findings []struct {
			Namespace string `json:"Namespace"`
			Kind      string `json:"Kind"`
			Name      string `json:"Name"`
			Results   []struct {
				Misconfigurations []struct {
					ID       string `json:"ID"`
					Title    string `json:"Title"`
					Message  string `json:"Message"`
					Severity string `json:"Severity"`
				} `json:"Misconfigurations"`
			} `json:"Results"`
		} `json:"Findings"`
	}
	if json.Unmarshal(bytes.TrimSpace(stdout), &parsed) != nil {
		st.Status = "ok"
		return EngineResult{Status: st}
	}
	var out []Finding
	for _, res := range parsed.Findings {
		loc := fmt.Sprintf("k8s/%s/%s/%s", res.Namespace, res.Kind, res.Name)
		for _, r := range res.Results {
			for _, m := range r.Misconfigurations {
				out = append(out, Finding{
					Engine:   "trivy-k8s",
					RuleID:   m.ID,
					Severity: normalizeSev(m.Severity),
					Category: "SECURITY",
					File:     loc,
					Line:     1,
					Column:   1,
					Message:  m.Title + ": " + m.Message,
				})
			}
		}
	}
	st.Status = "ok"
	st.Findings = len(out)
	return EngineResult{Status: st, Findings: out}
}

// 13. DETERMINISTIC AUTO-FIX (--fix) — runs JS/TS and Python fixers in parallel
func runAutoFix(binDir, target string, stack StackInfo, ig *ignoreMatcher) []string {
	var applied []string
	var mu sync.Mutex
	var wg sync.WaitGroup

	// JS/TS/CSS: run biome then oxlint on clean non-generated files so ignored/generated files aren't touched
	if stack.HasJS || stack.HasCSS {
		wg.Add(1)
		go func() {
			defer wg.Done()
			files := collectLintableFiles(target, ig, biomeExts)
			if len(files) == 0 {
				return
			}
			if exe := filepath.Join(binDir, exeName("biome")); fileExists(exe) {
				const batchSize = 150
				for i := 0; i < len(files); i += batchSize {
					end := i + batchSize
					if end > len(files) {
						end = len(files)
					}
					args := append([]string{"check", "--write", "--files-ignore-unknown=true"}, files[i:end]...)
					_, _, _ = runCmdTimeout(exe, args, target, fastEngineTimeout)
				}
				mu.Lock()
				applied = append(applied, "biome")
				mu.Unlock()
			}
			if stack.HasJS {
				if exe := filepath.Join(binDir, exeName("oxlint")); fileExists(exe) {
					args := []string{"--fix"}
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
					_, _, _ = runCmdTimeout(exe, args, target, fastEngineTimeout)
					mu.Lock()
					applied = append(applied, "oxlint")
					mu.Unlock()
				}
			}
		}()
	}
	if stack.HasPython {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if exe := filepath.Join(binDir, exeName("ruff")); fileExists(exe) {
				_, _, _ = runCmdTimeout(exe, []string{"check", "--fix", target}, "", fastEngineTimeout)
				mu.Lock()
				applied = append(applied, "ruff")
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return applied
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
