package main

import (
	"bufio"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// defaultIgnoredDirs covers common VCS, dependency, cache, and build output directories.
var ignoredDirs = map[string]bool{
	".git":          true,
	".hg":           true,
	".svn":          true,
	"node_modules":  true,
	"dist":          true,
	"dist-assets":   true,
	"build":         true,
	"out":           true,
	"target":        true,
	".venv":         true,
	"venv":          true,
	"__pycache__":   true,
	".next":         true,
	".nuxt":         true,
	".svelte-kit":   true,
	".astro":        true,
	".output":       true,
	".turbo":        true,
	".parcel-cache": true,
	".cache":        true,
	".wrangler":     true,
	".terraform":    true,
	".serverless":   true,
	"vendor":        true,
	".idea":         true,
	".vscode":       true,
	"coverage":      true,
	".tox":          true,
	".mypy_cache":   true,
	".ruff_cache":   true,
	".pytest_cache": true,
	"bin":           true,
	"obj":           true,
	".bastion":      true,
	".BASTION":      true,
}

type ignoreRule struct {
	pattern string // normalized slash-separated pattern
	dirOnly bool
	negated bool
	rooted  bool
	hasGlob bool
}

// ignoreMatcher unifies built-in ignoredDirs, root .gitignore patterns, and .bastion.yml excludes.
type ignoreMatcher struct {
	root         string
	useGitignore bool
	rules        []ignoreRule
	extraDirs    map[string]bool
	extraFiles   map[string]bool
}

func newIgnoreMatcher(root string, cfg ProjectConfig, useGitignore bool) *ignoreMatcher {
	m := &ignoreMatcher{
		root:         root,
		useGitignore: useGitignore,
		extraDirs:    make(map[string]bool),
		extraFiles:   make(map[string]bool),
	}

	if useGitignore {
		giPath := filepath.Join(root, ".gitignore")
		if f, err := os.Open(giPath); err == nil {
			defer f.Close()
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				m.addPattern(sc.Text())
			}
		}
	}

	for _, ex := range cfg.Exclude {
		m.addPattern(ex)
	}
	return m
}

func (m *ignoreMatcher) addPattern(raw string) {
	p := strings.TrimSpace(raw)
	if p == "" || strings.HasPrefix(p, "#") {
		return
	}
	negated := false
	if strings.HasPrefix(p, "!") {
		negated = true
		p = strings.TrimPrefix(p, "!")
	}
	p = filepath.ToSlash(p)
	p = strings.TrimPrefix(p, "./")

	dirOnly := strings.HasSuffix(p, "/")
	p = strings.TrimSuffix(p, "/")

	rooted := strings.HasPrefix(p, "/")
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return
	}
	if strings.Contains(p, "/") {
		rooted = true
	}

	hasGlob := strings.ContainsAny(p, "*?[")
	if !negated && !hasGlob {
		if dirOnly || isExistingDir(m.root, p) {
			m.extraDirs[p] = true
			dirOnly = true
		} else {
			m.extraFiles[p] = true
		}
	}

	m.rules = append(m.rules, ignoreRule{
		pattern: strings.ToLower(p),
		dirOnly: dirOnly,
		negated: negated,
		rooted:  rooted,
		hasGlob: hasGlob,
	})
}

func isExistingDir(root, rel string) bool {
	info, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
	return err == nil && info.IsDir()
}

// shouldIgnore reports whether the relative slash-separated path should be skipped.
func (m *ignoreMatcher) shouldIgnore(rel string, isDir bool) bool {
	if rel == "" || rel == "." {
		return false
	}
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	rel = strings.TrimSuffix(rel, "/")
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		if ignoredDirs[part] && (isDir || i < len(parts)-1) {
			return true
		}
	}
	if m == nil || len(m.rules) == 0 {
		return false
	}

	lowerRel := strings.ToLower(rel)
	base := strings.ToLower(parts[len(parts)-1])

	ignored := false
	for _, r := range m.rules {
		if matchIgnoreRule(r, lowerRel, base, parts, isDir) {
			ignored = !r.negated
		}
	}
	return ignored
}

func matchIgnoreRule(r ignoreRule, lowerRel, base string, parts []string, isDir bool) bool {
	if r.dirOnly {
		if r.rooted {
			return lowerRel == r.pattern || strings.HasPrefix(lowerRel, r.pattern+"/") || globMatch(r.pattern, lowerRel)
		}
		for i, part := range parts {
			if i == len(parts)-1 && !isDir {
				continue
			}
			if globMatch(r.pattern, strings.ToLower(part)) {
				return true
			}
		}
		return false
	}

	if r.rooted {
		if lowerRel == r.pattern || strings.HasPrefix(lowerRel, r.pattern+"/") {
			return true
		}
		return globMatch(r.pattern, lowerRel)
	}

	if globMatch(r.pattern, base) {
		return true
	}
	// Also match ancestor directories for bare patterns like "r2-seed" or "dist-assets"
	for i := 0; i < len(parts)-1; i++ {
		if globMatch(r.pattern, strings.ToLower(parts[i])) {
			return true
		}
	}
	return false
}

func globMatch(pat, val string) bool {
	if ok, err := path.Match(pat, val); err == nil && ok {
		return true
	}
	return pat == val
}

// skipDirNames returns sorted directory names/paths to pass to external tools (--skip-dirs, --exclude, --exclude-dir).
func (m *ignoreMatcher) skipDirNames() []string {
	seen := make(map[string]bool, len(ignoredDirs)+len(m.extraDirs))
	for d := range ignoredDirs {
		seen[d] = true
	}
	if m != nil {
		for d := range m.extraDirs {
			seen[d] = true
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// skipFileNames returns sorted ignored file paths/names from .gitignore and .bastion.yml.
func (m *ignoreMatcher) skipFileNames() []string {
	if m == nil {
		return nil
	}
	out := make([]string, 0, len(m.extraFiles))
	for f := range m.extraFiles {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// isGeneratedOrMinified identifies generated, bundled, minified, or declaration files that should
// not be linted, duplicated-checked, or flagged for god-file bloat (lockfiles remain eligible for SCA).
func isGeneratedOrMinified(rel string) bool {
	lower := strings.ToLower(filepath.Base(filepath.ToSlash(rel)))
	switch {
	case strings.HasSuffix(lower, ".d.ts"),
		strings.HasSuffix(lower, ".d.mts"),
		strings.HasSuffix(lower, ".d.cts"),
		strings.HasSuffix(lower, ".min.js"),
		strings.HasSuffix(lower, ".min.mjs"),
		strings.HasSuffix(lower, ".min.css"),
		strings.HasSuffix(lower, ".bundle.js"),
		strings.HasSuffix(lower, ".chunk.js"),
		strings.HasSuffix(lower, ".js.map"),
		strings.HasSuffix(lower, ".css.map"),
		strings.HasSuffix(lower, ".pb.go"),
		strings.HasSuffix(lower, "_pb2.py"),
		strings.HasSuffix(lower, ".g.dart"),
		strings.HasSuffix(lower, ".freezed.dart"),
		strings.HasSuffix(lower, ".generated.ts"),
		strings.HasSuffix(lower, ".generated.js"),
		strings.HasSuffix(lower, ".generated.go"),
		strings.HasSuffix(lower, ".snap"),
		strings.HasSuffix(lower, ".lock"),
		lower == "package-lock.json",
		lower == "pnpm-lock.yaml",
		lower == "go.sum",
		lower == "composer.lock",
		lower == "gemfile.lock":
		return true
	}
	return false
}

// isLockfile reports whether a file is a dependency manifest/lockfile that SCA tools must still inspect.
func isLockfile(rel string) bool {
	lower := strings.ToLower(filepath.Base(rel))
	switch lower {
	case "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
		"requirements.txt", "pyproject.toml", "poetry.lock", "pipfile.lock",
		"cargo.toml", "cargo.lock", "go.mod", "go.sum",
		"pom.xml", "build.gradle", "build.gradle.kts":
		return true
	}
	return false
}

// walkCleanFiles walks root skipping ignoredDirs, .gitignore matches, and .bastion.yml excludes.
func walkCleanFiles(root string, ig *ignoreMatcher, fn func(absPath, relSlash string, d fs.DirEntry) error) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if p == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if ig != nil && ig.shouldIgnore(relSlash, d.IsDir()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if ignoredDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		return fn(p, relSlash, d)
	})
}

// collectLintableFiles returns relative slash-separated paths of source files matching exts,
// excluding ignored paths and generated/minified files.
func collectLintableFiles(root string, ig *ignoreMatcher, exts map[string]bool) []string {
	var files []string
	_ = walkCleanFiles(root, ig, func(_, rel string, d fs.DirEntry) error {
		if isGeneratedOrMinified(rel) {
			return nil
		}
		if exts[strings.ToLower(filepath.Ext(d.Name()))] {
			files = append(files, rel)
		}
		return nil
	})
	sort.Strings(files)
	return files
}
