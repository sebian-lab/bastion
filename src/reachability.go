package main

import (
	"bufio"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	reJSImport  = regexp.MustCompile(`(?:from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\)|import\s+['"]([^'"]+)['"])`)
	rePyImport  = regexp.MustCompile(`^\s*(?:import|from)\s+([a-zA-Z0-9_\.]+)`)
	reRustUse   = regexp.MustCompile(`^\s*(?:use|extern\s+crate)\s+([a-zA-Z0-9_]+)`)
	rePkgFromMs = regexp.MustCompile(`^\[([^@\]\s]+)(?:@[^\]]+)?\]`)
)

type importIndex struct {
	jsImports   map[string]bool
	pyImports   map[string]bool
	rustImports map[string]bool
	npmDeps     map[string]bool
	npmDevDeps  map[string]bool
}

func normPkg(name string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "_", "-"))
}

func jsBasePkg(spec string) string {
	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") {
		return ""
	}
	parts := strings.Split(spec, "/")
	if strings.HasPrefix(spec, "@") && len(parts) >= 2 {
		return strings.ToLower(parts[0] + "/" + parts[1])
	}
	return strings.ToLower(parts[0])
}

func buildImportIndex(root string, ig *ignoreMatcher) importIndex {
	idx := importIndex{
		jsImports:   make(map[string]bool),
		pyImports:   make(map[string]bool),
		rustImports: make(map[string]bool),
		npmDeps:     make(map[string]bool),
		npmDevDeps:  make(map[string]bool),
	}

	_ = walkCleanFiles(root, ig, func(path string, rel string, d fs.DirEntry) error {
		if isGeneratedOrMinified(rel) && !isLockfile(rel) {
			return nil
		}
		name := d.Name()
		lower := strings.ToLower(name)
		if lower == "package.json" {
			if data, err := os.ReadFile(path); err == nil {
				var pj struct {
					Dependencies    map[string]string `json:"dependencies"`
					DevDependencies map[string]string `json:"devDependencies"`
				}
				if json.Unmarshal(data, &pj) == nil {
					for k := range pj.Dependencies {
						idx.npmDeps[strings.ToLower(k)] = true
					}
					for k := range pj.DevDependencies {
						idx.npmDevDeps[strings.ToLower(k)] = true
					}
				}
			}
			return nil
		}

		ext := strings.ToLower(filepath.Ext(name))
		switch ext {
		case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte":
			f, err := os.Open(path)
			if err != nil {
				return nil
			}
			defer f.Close()
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
			for sc.Scan() {
				for _, m := range reJSImport.FindAllStringSubmatch(sc.Text(), -1) {
					for _, g := range m[1:] {
						if g != "" {
							if base := jsBasePkg(g); base != "" {
								idx.jsImports[base] = true
							}
						}
					}
				}
			}
		case ".py", ".pyi":
			f, err := os.Open(path)
			if err != nil {
				return nil
			}
			defer f.Close()
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				if m := rePyImport.FindStringSubmatch(sc.Text()); len(m) > 1 {
					top := strings.Split(m[1], ".")[0]
					idx.pyImports[normPkg(top)] = true
				}
			}
		case ".rs":
			f, err := os.Open(path)
			if err != nil {
				return nil
			}
			defer f.Close()
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				if m := reRustUse.FindStringSubmatch(sc.Text()); len(m) > 1 {
					idx.rustImports[normPkg(m[1])] = true
				}
			}
		}
		return nil
	})
	return idx
}

// annotateReachability tags VULNERABILITY findings as REACHABLE, DEV_ONLY, or LIKELY_UNUSED
// based on actual source imports and package manifests.
func annotateReachability(root string, stack StackInfo, ig *ignoreMatcher, findings []Finding) []Finding {
	hasVulns := false
	for _, f := range findings {
		if f.Category == "VULNERABILITY" {
			hasVulns = true
			break
		}
	}
	if !hasVulns {
		return findings
	}

	idx := buildImportIndex(root, ig)
	for i := range findings {
		f := &findings[i]
		if f.Category != "VULNERABILITY" || f.Reachability != "" {
			continue
		}
		m := rePkgFromMs.FindStringSubmatch(f.Message)
		if len(m) < 2 {
			continue
		}
		pkg := strings.ToLower(m[1])
		lowerFile := strings.ToLower(f.File)

		switch {
		case strings.Contains(lowerFile, "package") || strings.Contains(lowerFile, "yarn.lock") || strings.Contains(lowerFile, "pnpm"):
			if idx.jsImports[pkg] {
				f.Reachability = "REACHABLE"
			} else if idx.npmDevDeps[pkg] && !idx.npmDeps[pkg] {
				f.Reachability = "DEV_ONLY"
			} else if stack.HasJS {
				f.Reachability = "LIKELY_UNUSED"
			}
		case strings.Contains(lowerFile, "requirements") || strings.Contains(lowerFile, "poetry") || strings.Contains(lowerFile, "pipfile") || strings.Contains(lowerFile, "pyproject"):
			if idx.pyImports[normPkg(pkg)] {
				f.Reachability = "REACHABLE"
			} else if stack.HasPython {
				f.Reachability = "LIKELY_UNUSED"
			}
		case strings.Contains(lowerFile, "cargo"):
			if idx.rustImports[normPkg(pkg)] {
				f.Reachability = "REACHABLE"
			} else if stack.HasRust {
				f.Reachability = "LIKELY_UNUSED"
			}
		}
	}
	return findings
}
