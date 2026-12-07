package main

import (
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

var ignoredDirs = map[string]bool{
	".git":          true,
	"node_modules":  true,
	"dist":          true,
	"build":         true,
	"target":        true,
	".venv":         true,
	"venv":          true,
	"__pycache__":   true,
	".next":         true,
	".nuxt":         true,
	".svelte-kit":   true,
	".cache":        true,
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
}

func detectStack(root string) StackInfo {
	info := StackInfo{
		Languages: make(map[string]int),
	}
	fwSet := make(map[string]bool)

	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && ignoredDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}

		info.TotalFiles++
		lower := strings.ToLower(name)
		ext := strings.ToLower(filepath.Ext(name))

		// Framework / manifest detection
		switch {
		case strings.HasPrefix(lower, "vite.config."):
			fwSet["Vite"] = true
			info.HasJS = true
		case lower == "package.json":
			fwSet["Node/JS"] = true
			info.HasDepsIaC = true
			info.HasJSON = true
		case lower == "package-lock.json" || lower == "yarn.lock" || lower == "pnpm-lock.yaml":
			info.HasDepsIaC = true
		case lower == "requirements.txt" || lower == "pyproject.toml" || lower == "poetry.lock" || lower == "pipfile.lock":
			info.HasDepsIaC = true
		case lower == "pom.xml" || lower == "build.gradle" || lower == "build.gradle.kts":
			fwSet["Java/JVM"] = true
			info.HasDepsIaC = true
		case lower == "cargo.toml" || lower == "cargo.lock":
			fwSet["Cargo/Rust"] = true
			info.HasDepsIaC = true
		case lower == "go.mod" || lower == "go.sum":
			fwSet["Go"] = true
			info.HasDepsIaC = true
		case lower == "dockerfile" || strings.HasPrefix(lower, "dockerfile.") || lower == "docker-compose.yml" || lower == "docker-compose.yaml":
			fwSet["Docker"] = true
			info.HasDepsIaC = true
		case lower == "cmakelists.txt" || lower == "makefile":
			fwSet["C/C++ Build"] = true
		}

		// Extension-based language detection
		switch ext {
		case ".js", ".mjs", ".cjs", ".jsx":
			info.Languages["JavaScript"]++
			info.HasJS = true
			if ext == ".jsx" {
				fwSet["React/JSX"] = true
			}
		case ".ts", ".mts", ".cts", ".tsx":
			info.Languages["TypeScript"]++
			info.HasJS = true
			if ext == ".tsx" {
				fwSet["React/TSX"] = true
			}
		case ".css", ".scss", ".less":
			info.Languages["CSS"]++
			info.HasCSS = true
		case ".py", ".pyi":
			info.Languages["Python"]++
			info.HasPython = true
		case ".java":
			info.Languages["Java"]++
			info.HasJava = true
		case ".c", ".h":
			info.Languages["C"]++
			info.HasCCpp = true
		case ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx":
			info.Languages["C++"]++
			info.HasCCpp = true
		case ".rs":
			info.Languages["Rust"]++
			info.HasRust = true
		case ".go":
			info.Languages["Go"]++
			info.HasGo = true
		case ".json", ".jsonc":
			info.Languages["JSON"]++
			info.HasJSON = true
		case ".tf", ".tfvars":
			info.Languages["Terraform"]++
			info.HasDepsIaC = true
		case ".yml", ".yaml":
			info.Languages["YAML"]++
		case ".html", ".htm":
			info.Languages["HTML"]++
			info.HasHTML = true
		}
		return nil
	})

	for fw := range fwSet {
		info.Frameworks = append(info.Frameworks, fw)
	}
	sort.Strings(info.Frameworks)
	return info
}
