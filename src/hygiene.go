package main

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	godFileWarnLines   = 400
	godFileHighLines   = 800
	dirCrowdThreshold  = 15
	maxNestingDepth    = 5
	largeAssetMaxBytes = 512 * 1024 // 512 KB
)

var sourceCodeExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".jsx": true,
	".ts": true, ".mts": true, ".cts": true, ".tsx": true,
	".vue": true, ".svelte": true,
	".py": true, ".pyi": true,
	".go": true, ".rs": true, ".java": true, ".kt": true,
	".c": true, ".h": true, ".cpp": true, ".cc": true, ".cxx": true, ".hpp": true, ".hh": true,
	".rb": true, ".php": true, ".cs": true, ".swift": true,
	".css": true, ".scss": true, ".less": true,
}

var vagueBaseNames = map[string]bool{
	"utils": true, "util": true, "helpers": true, "helper": true,
	"misc": true, "common": true, "stuff": true, "temp": true, "tmp": true,
	"new_file": true, "newfile": true, "backup": true, "old": true,
	"copy": true, "scratch": true, "draft": true, "test2": true, "index2": true,
	"foo": true, "bar": true,
}

// runHygiene executes Bastion's built-in multi-language Architecture & Hygiene engine.
// Zero external dependencies; designed to catch AI-agent anti-patterns (god files, junk names,
// mixed naming styles, deep nesting, crowded directories, large stray assets).
func runHygiene(target string, ig *ignoreMatcher) EngineResult {
	st := EngineStatus{Name: "hygiene", Repo: "bastion/builtin"}
	start := time.Now()

	var findings []Finding
	dirSourceCount := make(map[string]int)
	dirStyles := make(map[string]map[string][]string) // dir -> style -> []filenames
	hasRootReadme := false

	_ = walkCleanFiles(target, ig, func(absPath, rel string, d fs.DirEntry) error {
		name := d.Name()
		lowerName := strings.ToLower(name)
		dir := path.Dir(rel)
		if dir == "." {
			if strings.HasPrefix(lowerName, "readme") {
				hasRootReadme = true
			}
		}

		if isGeneratedOrMinified(rel) || isLockfile(rel) {
			return nil
		}

		// Oversized non-ignored file (potential committed bundle/dataset bloat); skip docs media assets.
		if info, err := d.Info(); err == nil && info.Size() > largeAssetMaxBytes && !isDocsMedia(rel) {
			kb := info.Size() / 1024
			findings = append(findings, Finding{
				Engine:     "hygiene",
				RuleID:     "arch/large-file",
				Severity:   "LOW",
				Category:   "ARCHITECTURE",
				File:       rel,
				Line:       1,
				Column:     1,
				Message:    fmt.Sprintf("Large file in source tree (%d KB) increases scan/agent context bloat.", kb),
				Suggestion: "Move generated assets/datasets to a gitignored folder, add to .bastion.yml exclude, or load externally.",
			})
		}

		ext := strings.ToLower(filepath.Ext(name))
		if !sourceCodeExts[ext] {
			return nil
		}

		// Track directory crowding
		dirSourceCount[dir]++

		// Deep nesting check
		if dir != "." {
			depth := strings.Count(dir, "/") + 1
			if depth > maxNestingDepth {
				findings = append(findings, Finding{
					Engine:     "hygiene",
					RuleID:     "arch/deep-nesting",
					Severity:   "LOW",
					Category:   "ARCHITECTURE",
					File:       rel,
					Line:       1,
					Column:     1,
					Message:    fmt.Sprintf("Directory nesting depth is %d (recommended max %d).", depth, maxNestingDepth),
					Suggestion: "Flatten overly nested directories into cohesive feature/domain folders.",
				})
			}
		}

		// Strip compound suffixes (e.g., foo.test.ts -> foo, bar_test.go -> bar_test)
		stem := strings.TrimSuffix(name, filepath.Ext(name))
		if i := strings.IndexByte(stem, '.'); i > 0 {
			stem = stem[:i]
		}
		lowerStem := strings.ToLower(stem)

		// Vague / junk naming check
		if vagueBaseNames[lowerStem] {
			findings = append(findings, Finding{
				Engine:     "hygiene",
				RuleID:     "arch/vague-filename",
				Severity:   "LOW",
				Category:   "ARCHITECTURE",
				File:       rel,
				Line:       1,
				Column:     1,
				Message:    fmt.Sprintf("Generic/vague filename %q obscures module responsibility.", name),
				Suggestion: "Rename after the specific domain or capability it owns (e.g. dateFormat, taxCalculator, authSession).",
			})
		}

		// Track casing convention per directory (skip single-word stems and tests/entry files)
		if !strings.HasSuffix(lowerStem, "_test") && lowerStem != "index" && lowerStem != "main" && lowerStem != "__init__" {
			if style := detectCaseStyle(stem); style != "" {
				if dirStyles[dir] == nil {
					dirStyles[dir] = make(map[string][]string)
				}
				dirStyles[dir][style] = append(dirStyles[dir][style], name)
			}
		}

		// God-file / bloat detection (non-empty lines)
		lines := countNonEmptyLines(absPath)
		if lines > godFileHighLines {
			findings = append(findings, Finding{
				Engine:     "hygiene",
				RuleID:     "arch/god-file",
				Severity:   "HIGH",
				Category:   "ARCHITECTURE",
				File:       rel,
				Line:       1,
				Column:     1,
				Message:    fmt.Sprintf("Oversized source file (%d non-empty lines; high threshold %d).", lines, godFileHighLines),
				Suggestion: fmt.Sprintf("Split %s by cohesive domain responsibility into focused modules (<%d LOC each).", name, godFileWarnLines),
			})
		} else if lines > godFileWarnLines {
			findings = append(findings, Finding{
				Engine:     "hygiene",
				RuleID:     "arch/large-module",
				Severity:   "MEDIUM",
				Category:   "ARCHITECTURE",
				File:       rel,
				Line:       1,
				Column:     1,
				Message:    fmt.Sprintf("Large source file (%d non-empty lines; recommended max %d).", lines, godFileWarnLines),
				Suggestion: fmt.Sprintf("Consider extracting logical submodules out of %s before it grows further.", name),
			})
		}

		return nil
	})

	// Emit directory crowding findings
	var crowdedDirs []string
	for d, n := range dirSourceCount {
		if n > dirCrowdThreshold {
			crowdedDirs = append(crowdedDirs, d)
		}
	}
	sort.Strings(crowdedDirs)
	for _, d := range crowdedDirs {
		findings = append(findings, Finding{
			Engine:     "hygiene",
			RuleID:     "arch/dir-crowding",
			Severity:   "LOW",
			Category:   "ARCHITECTURE",
			File:       d,
			Line:       1,
			Column:     1,
			Message:    fmt.Sprintf("Directory contains %d source files (recommended max %d).", dirSourceCount[d], dirCrowdThreshold),
			Suggestion: "Group related files into feature or layer subdirectories for easier navigation.",
		})
	}

	// Emit mixed naming style findings per directory
	var styleDirs []string
	for d, styles := range dirStyles {
		if len(styles) >= 2 {
			styleDirs = append(styleDirs, d)
		}
	}
	sort.Strings(styleDirs)
	for _, d := range styleDirs {
		styles := dirStyles[d]
		var keys []string
		for k := range styles {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			examples := styles[k]
			sort.Strings(examples)
			if len(examples) > 2 {
				examples = examples[:2]
			}
			parts = append(parts, fmt.Sprintf("%s (%s)", k, strings.Join(examples, ", ")))
		}
		findings = append(findings, Finding{
			Engine:     "hygiene",
			RuleID:     "arch/mixed-naming",
			Severity:   "LOW",
			Category:   "ARCHITECTURE",
			File:       d,
			Line:       1,
			Column:     1,
			Message:    fmt.Sprintf("Mixed filename casing styles in directory: %s.", strings.Join(parts, " vs ")),
			Suggestion: "Standardize all files in this directory on one casing convention (e.g. via .ls-lint.yml).",
		})
	}

	// Missing root README (advisory INFO only when there are source files)
	if !hasRootReadme && len(dirSourceCount) > 0 {
		findings = append(findings, Finding{
			Engine:     "hygiene",
			RuleID:     "arch/missing-readme",
			Severity:   "INFO",
			Category:   "ARCHITECTURE",
			File:       ".",
			Line:       1,
			Column:     1,
			Message:    "Missing root README.md explaining architecture, setup, and scripts.",
			Suggestion: "Add a concise README.md documenting entry points, env vars, and dev/test commands for humans and AI agents.",
		})
	}

	st.DurationMs = time.Since(start).Milliseconds()
	st.Status = "ok"
	st.Findings = len(findings)
	return EngineResult{Status: st, Findings: findings}
}

// detectCaseStyle returns "snake_case", "kebab-case", "camelCase", or "PascalCase" for multi-word names.
// Returns "" for single-word lowercase names (ambiguous across styles) or ALL_CAPS constants.
func detectCaseStyle(stem string) string {
	if len(stem) < 2 {
		return ""
	}
	hasUnderscore := strings.ContainsRune(stem, '_')
	hasHyphen := strings.ContainsRune(stem, '-')
	hasUpper := false
	hasLower := false
	for _, r := range stem {
		if unicode.IsUpper(r) {
			hasUpper = true
		}
		if unicode.IsLower(r) {
			hasLower = true
		}
	}
	if !hasLower {
		return "" // e.g., README, Makefile, CONST
	}
	switch {
	case hasUnderscore && !hasHyphen && !hasUpper:
		return "snake_case"
	case hasHyphen && !hasUnderscore && !hasUpper:
		return "kebab-case"
	case !hasUnderscore && !hasHyphen && hasUpper:
		if unicode.IsUpper(rune(stem[0])) {
			return "PascalCase"
		}
		return "camelCase"
	default:
		return ""
	}
}

func isDocsMedia(rel string) bool {
	lower := strings.ToLower(rel)
	if !strings.HasPrefix(lower, "docs/") && !strings.Contains(lower, "/docs/") {
		return false
	}
	switch strings.ToLower(path.Ext(lower)) {
	case ".gif", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".ico", ".mp4", ".webm":
		return true
	}
	return false
}

func countNonEmptyLines(absPath string) int {
	f, err := os.Open(absPath)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	n := 0
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			n++
		}
	}
	return n
}
