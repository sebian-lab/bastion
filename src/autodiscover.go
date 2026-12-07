package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// DiscoveredURL represents a local development/API endpoint inferred from project configs.
type DiscoveredURL struct {
	URL    string `json:"url"`
	Source string `json:"source"` // e.g. "vite.config.ts", "pyproject.toml (FastAPI)", "docker-compose.yml"
}

// DiscoveredProject captures auto-detected frameworks, URLs, build configs, and exclude paths.
type DiscoveredProject struct {
	Stacks       []string        `json:"stacks"`
	ConfigFiles  []string        `json:"config_files"`
	URLs         []DiscoveredURL `json:"urls"`
	CppCompileDB string          `json:"cpp_compile_db,omitempty"`
	CppStandard  string          `json:"cpp_standard,omitempty"`
	HasCppBuild  bool            `json:"has_cpp_build,omitempty"`
	HasCargo     bool            `json:"has_cargo,omitempty"`
	Excludes     []string        `json:"excludes,omitempty"`
}

var (
	reVitePort     = regexp.MustCompile(`(?s)server\s*:\s*\{[^}]*?\bport\s*:\s*(\d{2,5})`)
	reViteHost     = regexp.MustCompile(`(?s)server\s*:\s*\{[^}]*?\bhost\s*:\s*['"]([^'"]+)['"]`)
	reViteHTTPS    = regexp.MustCompile(`(?s)server\s*:\s*\{[^}]*?\bhttps\s*:\s*(true|\{)`)
	reViteOutDir   = regexp.MustCompile(`(?s)build\s*:\s*\{[^}]*?\boutDir\s*:\s*['"]([^'"]+)['"]`)
	reViteProxy    = regexp.MustCompile(`(?m)\btarget\s*:\s*['"](https?://[^'"]+)['"]`)
	reCliPort      = regexp.MustCompile(`(?:--port|-p)\s*[=\s]\s*(\d{2,5})`)
	reUvicornPort  = regexp.MustCompile(`uvicorn[^\n]*--port\s*[=\s]\s*(\d{2,5})`)
	reFlaskPort    = regexp.MustCompile(`\.run\([^)]*port\s*=\s*(\d{2,5})`)
	reDjangoPort   = regexp.MustCompile(`runserver\s+(?:[\d.]+:)?(\d{2,5})`)
	reCmakeStd     = regexp.MustCompile(`(?i)CMAKE_CXX_STANDARD\s+(\d{2})`)
	reStdFlag      = regexp.MustCompile(`-std=(c\+\+\d{2}|gnu\+\+\d{2})`)
	reComposePort  = regexp.MustCompile(`^\s*-\s*["']?(?:[\d.]+:)?(\d{2,5}):\d{2,5}["']?`)
	reEnvPort      = regexp.MustCompile(`(?m)^\s*(?:APP_PORT|SERVER_PORT|API_PORT|PORT)\s*=\s*["']?(\d{2,5})["']?`)
	reEnvURL       = regexp.MustCompile(`(?m)^\s*(?:VITE_[A-Z0-9_]*URL|NEXT_PUBLIC_[A-Z0-9_]*URL|API_URL|BACKEND_URL|APP_URL|BASE_URL)\s*=\s*["']?(https?://[^\s"']+)["']?`)
)

// isProjectConfigFile returns true if the given relative path is a project config file
// that Bastion inspects for auto-discovery (used by --watch to trigger incremental config sync).
func isProjectConfigFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	switch {
	case strings.HasPrefix(base, "vite.config."),
		strings.HasPrefix(base, "next.config."),
		strings.HasPrefix(base, "nuxt.config."),
		strings.HasPrefix(base, "svelte.config."),
		strings.HasPrefix(base, "astro.config."),
		base == "package.json",
		base == "pyproject.toml",
		base == "requirements.txt",
		base == "ruff.toml",
		base == ".ruff.toml",
		base == "cmakelists.txt",
		base == "makefile",
		base == "meson.build",
		base == "compile_commands.json",
		base == ".clang-tidy",
		base == "cargo.toml",
		base == "go.mod",
		base == "docker-compose.yml",
		base == "docker-compose.yaml",
		base == "compose.yml",
		base == "compose.yaml",
		base == ".env",
		base == ".env.local",
		base == ".env.development":
		return true
	}
	return false
}

// isBastionConfigFile returns true if rel is the repository's .bastion.yml / .BASTION.yml.
func isBastionConfigFile(rel string) bool {
	if strings.Contains(filepath.ToSlash(rel), "/") {
		return false
	}
	lower := strings.ToLower(rel)
	return lower == ".bastion.yml" || lower == ".bastion.yaml"
}

// discoverProject inspects project config files (Vite, Python, C/C++, Docker, .env, etc.)
// to auto-detect dev/API URLs, C++ compile_commands.json, build excludes, and stacks.
func discoverProject(root string) DiscoveredProject {
	var res DiscoveredProject
	stackSet := make(map[string]bool)
	cfgSet := make(map[string]bool)
	excludeSet := make(map[string]bool)
	urlSeen := make(map[string]bool)

	addURL := func(rawURL, source string) {
		norm, ok := normalizeLocalURL(rawURL)
		if !ok || urlSeen[norm] {
			return
		}
		urlSeen[norm] = true
		res.URLs = append(res.URLs, DiscoveredURL{URL: norm, Source: source})
	}
	addCfg := func(rel string) {
		rel = filepath.ToSlash(rel)
		if !cfgSet[rel] {
			cfgSet[rel] = true
			res.ConfigFiles = append(res.ConfigFiles, rel)
		}
	}
	addExclude := func(dir string) {
		dir = strings.TrimSpace(filepath.ToSlash(dir))
		dir = strings.TrimPrefix(dir, "./")
		if dir == "" || dir == "." {
			return
		}
		if !strings.HasSuffix(dir, "/") {
			dir += "/"
		}
		if !excludeSet[dir] {
			excludeSet[dir] = true
			res.Excludes = append(res.Excludes, dir)
		}
	}

	// Check common C++ build dirs for compile_commands.json even though build/ is in ignoredDirs.
	for _, candidate := range []string{
		"compile_commands.json",
		"build/compile_commands.json",
		"out/build/compile_commands.json",
		"cmake-build-debug/compile_commands.json",
		"cmake-build-release/compile_commands.json",
		"builddir/compile_commands.json",
	} {
		full := filepath.Join(root, filepath.FromSlash(candidate))
		if fileExists(full) {
			res.CppCompileDB = candidate
			res.HasCppBuild = true
			stackSet["C/C++"] = true
			addCfg(candidate)
			break
		}
	}

	// Walk up to depth 3 to catch monorepos (e.g., frontend/vite.config.ts, backend/pyproject.toml).
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		depth := 0
		if relSlash != "." {
			depth = strings.Count(relSlash, "/") + 1
		}

		if d.IsDir() {
			name := d.Name()
			if path != root && (ignoredDirs[name] || strings.EqualFold(name, ".bastion") || depth > 3) {
				return filepath.SkipDir
			}
			return nil
		}
		if depth > 3 {
			return nil
		}

		base := strings.ToLower(d.Name())
		switch {
		case strings.HasPrefix(base, "vite.config."):
			stackSet["Vite"] = true
			addCfg(relSlash)
			if data, err := readSmallFile(path); err == nil {
				inspectViteConfig(data, relSlash, addURL, addExclude)
			}

		case strings.HasPrefix(base, "next.config."):
			stackSet["Next.js"] = true
			addCfg(relSlash)
			addURL("http://localhost:3000", relSlash)

		case strings.HasPrefix(base, "nuxt.config."):
			stackSet["Nuxt"] = true
			addCfg(relSlash)
			addURL("http://localhost:3000", relSlash)

		case strings.HasPrefix(base, "astro.config."):
			stackSet["Astro"] = true
			addCfg(relSlash)
			addURL("http://localhost:4321", relSlash)

		case base == "package.json":
			addCfg(relSlash)
			if data, err := readSmallFile(path); err == nil {
				inspectPackageJSON(data, relSlash, stackSet, addURL)
			}

		case base == "pyproject.toml" || base == "requirements.txt":
			stackSet["Python"] = true
			addCfg(relSlash)
			if data, err := readSmallFile(path); err == nil {
				inspectPythonManifest(data, relSlash, stackSet, addURL)
			}

		case base == "manage.py":
			stackSet["Python/Django"] = true
			addCfg(relSlash)
			addURL("http://localhost:8000", relSlash)

		case base == "main.py" || base == "app.py" || base == "server.py":
			if data, err := readSmallFile(path); err == nil {
				inspectPythonEntry(data, relSlash, stackSet, addURL)
			}

		case base == "cmakelists.txt" || base == "makefile" || base == "meson.build" || base == ".clang-tidy":
			stackSet["C/C++"] = true
			res.HasCppBuild = true
			addCfg(relSlash)
			if data, err := readSmallFile(path); err == nil {
				if m := reCmakeStd.FindStringSubmatch(data); len(m) == 2 && res.CppStandard == "" {
					res.CppStandard = "c++" + m[1]
				} else if m := reStdFlag.FindStringSubmatch(data); len(m) == 2 && res.CppStandard == "" {
					res.CppStandard = m[1]
				}
			}

		case base == "cargo.toml":
			stackSet["Rust"] = true
			res.HasCargo = true
			addCfg(relSlash)

		case base == "go.mod":
			stackSet["Go"] = true
			addCfg(relSlash)

		case base == "docker-compose.yml" || base == "docker-compose.yaml" || base == "compose.yml" || base == "compose.yaml":
			stackSet["Docker"] = true
			addCfg(relSlash)
			if data, err := readSmallFile(path); err == nil {
				inspectDockerCompose(data, relSlash, addURL)
			}

		case base == ".env" || base == ".env.local" || base == ".env.development":
			addCfg(relSlash)
			if data, err := readSmallFile(path); err == nil {
				inspectEnvFile(data, relSlash, addURL)
			}
		}
		return nil
	})

	for s := range stackSet {
		res.Stacks = append(res.Stacks, s)
	}
	sort.Strings(res.Stacks)
	sort.Strings(res.ConfigFiles)
	sort.Strings(res.Excludes)
	return res
}

func readSmallFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Size() > 512*1024 {
		return "", fmt.Errorf("file too large")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func normalizeLocalURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimRight(raw, "/")
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "localhost", "127.0.0.1", "0.0.0.0", "::1":
		if host == "0.0.0.0" {
			if p := u.Port(); p != "" {
				u.Host = "localhost:" + p
			} else {
				u.Host = "localhost"
			}
		}
		return strings.TrimRight(u.String(), "/"), true
	default:
		// Only auto-suggest local dev URLs so we never accidentally target external/prod hosts.
		return "", false
	}
}

func inspectViteConfig(content, rel string, addURL func(string, string), addExclude func(string)) {
	scheme := "http"
	if reViteHTTPS.MatchString(content) {
		scheme = "https"
	}
	host := "localhost"
	if m := reViteHost.FindStringSubmatch(content); len(m) == 2 {
		h := strings.TrimSpace(m[1])
		if h == "127.0.0.1" || h == "localhost" {
			host = h
		}
	}
	port := "5173"
	if m := reVitePort.FindStringSubmatch(content); len(m) == 2 {
		port = m[1]
	}
	addURL(fmt.Sprintf("%s://%s:%s", scheme, host, port), rel)

	for _, m := range reViteProxy.FindAllStringSubmatch(content, -1) {
		if len(m) == 2 {
			addURL(m[1], rel+" (proxy)")
		}
	}
	if m := reViteOutDir.FindStringSubmatch(content); len(m) == 2 {
		dir := filepath.Dir(rel)
		outDir := m[1]
		if dir != "." && !strings.HasPrefix(outDir, "/") && !strings.HasPrefix(outDir, "..") {
			outDir = filepath.ToSlash(filepath.Join(dir, outDir))
		}
		addExclude(outDir)
	}
}

func inspectPackageJSON(content, rel string, stackSet map[string]bool, addURL func(string, string)) {
	var pkg struct {
		Scripts         map[string]string `json:"scripts"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal([]byte(content), &pkg) != nil {
		return
	}
	hasDep := func(name string) bool {
		_, ok1 := pkg.Dependencies[name]
		_, ok2 := pkg.DevDependencies[name]
		return ok1 || ok2
	}
	if hasDep("vite") {
		stackSet["Vite"] = true
	}
	if hasDep("next") {
		stackSet["Next.js"] = true
	}
	if hasDep("react") {
		stackSet["React"] = true
	}
	if hasDep("vue") {
		stackSet["Vue"] = true
	}
	if hasDep("svelte") {
		stackSet["Svelte"] = true
	}
	for _, scriptKey := range []string{"dev", "start", "serve"} {
		sc := pkg.Scripts[scriptKey]
		if sc == "" {
			continue
		}
		if m := reCliPort.FindStringSubmatch(sc); len(m) == 2 {
			addURL("http://localhost:"+m[1], rel+" (scripts."+scriptKey+")")
		} else if strings.Contains(sc, "vite") {
			addURL("http://localhost:5173", rel+" (scripts."+scriptKey+")")
		} else if strings.Contains(sc, "next dev") {
			addURL("http://localhost:3000", rel+" (scripts."+scriptKey+")")
		}
	}
}

func inspectPythonManifest(content, rel string, stackSet map[string]bool, addURL func(string, string)) {
	lower := strings.ToLower(content)
	if strings.Contains(lower, "fastapi") || strings.Contains(lower, "uvicorn") {
		stackSet["Python/FastAPI"] = true
		addURL("http://localhost:8000", rel+" (FastAPI/Uvicorn)")
	}
	if strings.Contains(lower, "django") {
		stackSet["Python/Django"] = true
		addURL("http://localhost:8000", rel+" (Django)")
	}
	if strings.Contains(lower, "flask") {
		stackSet["Python/Flask"] = true
		addURL("http://localhost:5000", rel+" (Flask)")
	}
}

func inspectPythonEntry(content, rel string, stackSet map[string]bool, addURL func(string, string)) {
	if strings.Contains(content, "FastAPI(") {
		stackSet["Python/FastAPI"] = true
		if m := reUvicornPort.FindStringSubmatch(content); len(m) == 2 {
			addURL("http://localhost:"+m[1], rel)
		} else {
			addURL("http://localhost:8000", rel+" (FastAPI)")
		}
	}
	if strings.Contains(content, "Flask(") {
		stackSet["Python/Flask"] = true
		if m := reFlaskPort.FindStringSubmatch(content); len(m) == 2 {
			addURL("http://localhost:"+m[1], rel)
		} else {
			addURL("http://localhost:5000", rel+" (Flask)")
		}
	}
	if m := reDjangoPort.FindStringSubmatch(content); len(m) == 2 {
		addURL("http://localhost:"+m[1], rel)
	}
}

func inspectDockerCompose(content, rel string, addURL func(string, string)) {
	// Only add common HTTP/API ports (skip obvious DB ports like 5432, 3306, 6379, 27017).
	dbPorts := map[int]bool{5432: true, 3306: true, 6379: true, 27017: true, 9200: true, 5672: true, 11211: true, 1433: true}
	for _, line := range strings.Split(content, "\n") {
		if m := reComposePort.FindStringSubmatch(line); len(m) == 2 {
			p, err := strconv.Atoi(m[1])
			if err != nil || p < 80 || p > 65535 || dbPorts[p] {
				continue
			}
			addURL(fmt.Sprintf("http://localhost:%d", p), rel)
		}
	}
}

func inspectEnvFile(content, rel string, addURL func(string, string)) {
	for _, m := range reEnvURL.FindAllStringSubmatch(content, -1) {
		if len(m) == 2 {
			addURL(m[1], rel)
		}
	}
	if m := reEnvPort.FindStringSubmatch(content); len(m) == 2 {
		addURL("http://localhost:"+m[1], rel)
	}
}
