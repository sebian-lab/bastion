package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type ProjectConfig struct {
	Path         string
	FailOn       string
	Format       string
	Dast         string
	DastHeader   string
	Offline      bool
	Compiler     bool
	CppCompileDB string
	AutoUpdate   *bool
	Hygiene      *bool
	LsLint       *bool
	Exclude      []string
	IgnoreRules  []string
}

func (c ProjectConfig) AutoUpdateEnabled() bool {
	if c.AutoUpdate == nil {
		return true
	}
	return *c.AutoUpdate
}

func (c ProjectConfig) HygieneEnabled() bool {
	if c.Hygiene == nil {
		return true
	}
	return *c.Hygiene
}

func (c ProjectConfig) LsLintEnabled() bool {
	if c.LsLint == nil {
		return true
	}
	return *c.LsLint
}

func (c ProjectConfig) DastURLs() []string {
	if strings.TrimSpace(c.Dast) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(c.Dast, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func findProjectConfigPath(root string) string {
	for _, name := range []string{".bastion.yml", ".bastion.yaml", ".BASTION.yml", ".BASTION.yaml"} {
		p := filepath.Join(root, name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// loadProjectConfig parses .bastion.yml (or .BASTION.yml / .yaml) from target root using Go stdlib.
func loadProjectConfig(root string) ProjectConfig {
	var cfg ProjectConfig
	path := findProjectConfigPath(root)
	if path == "" {
		return cfg
	}
	cfg.Path = path

	f, err := os.Open(path)
	if err != nil {
		return cfg
	}
	defer f.Close()

	var currentList string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "- ") {
			val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")), `"'`)
			if val != "" {
				switch currentList {
				case "exclude":
					cfg.Exclude = append(cfg.Exclude, filepath.ToSlash(val))
				case "ignore_rules":
					cfg.IgnoreRules = append(cfg.IgnoreRules, val)
				}
			}
			continue
		}

		currentList = ""
		kv := strings.SplitN(trimmed, ":", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		val := strings.Trim(strings.TrimSpace(kv[1]), `"'`)
		switch key {
		case "exclude":
			currentList = "exclude"
		case "ignore_rules":
			currentList = "ignore_rules"
		case "fail_on":
			cfg.FailOn = val
		case "format":
			cfg.Format = val
		case "dast":
			cfg.Dast = val
		case "dast_header":
			cfg.DastHeader = val
		case "offline":
			cfg.Offline = strings.EqualFold(val, "true")
		case "compiler":
			cfg.Compiler = strings.EqualFold(val, "true")
		case "cpp_compile_db":
			cfg.CppCompileDB = filepath.ToSlash(val)
		case "auto_update":
			b := strings.EqualFold(val, "true")
			cfg.AutoUpdate = &b
		case "hygiene":
			b := strings.EqualFold(val, "true")
			cfg.Hygiene = &b
		case "ls_lint":
			b := strings.EqualFold(val, "true")
			cfg.LsLint = &b
		}
	}
	return cfg
}

// ConfigPatch describes incremental changes to merge into .bastion.yml without overwriting user edits.
type ConfigPatch struct {
	AddDastURLs  []string
	SetCompiler  *bool
	CppCompileDB string
	AddExcludes  []string
	FailOn       string
	EnsureExists bool
}

// mergeProjectConfig creates or incrementally updates .bastion.yml while preserving existing
// comments, ordering, and manual user settings.
func mergeProjectConfig(root string, patch ConfigPatch) (string, bool, error) {
	path := findProjectConfigPath(root)
	existed := path != ""
	if !existed {
		path = filepath.Join(root, ".bastion.yml")
	}

	var lines []string
	if existed {
		raw, err := os.ReadFile(path)
		if err != nil {
			return path, false, err
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		text = strings.TrimRight(text, "\n")
		if text != "" {
			lines = strings.Split(text, "\n")
		}
	} else {
		lines = []string{
			"# Auto-managed by Bastion (manual edits are preserved on incremental updates)",
			"auto_update: true",
		}
	}

	changed := !existed && patch.EnsureExists

	// Helper to set or append a scalar key.
	setScalar := func(key, value string) {
		prefix := key + ":"
		formatted := value
		if strings.ContainsAny(value, " ,:#") {
			formatted = fmt.Sprintf("%q", value)
		}
		newLine := fmt.Sprintf("%s: %s", key, formatted)
		for i, ln := range lines {
			tr := strings.TrimSpace(ln)
			if strings.HasPrefix(tr, "#") {
				continue
			}
			if strings.HasPrefix(strings.ToLower(tr), prefix) {
				if strings.TrimSpace(ln) != newLine {
					lines[i] = newLine
					changed = true
				}
				return
			}
		}
		lines = append(lines, newLine)
		changed = true
	}

	// Merge DAST URLs (append new ones to existing comma-separated list without clobbering).
	if len(patch.AddDastURLs) > 0 {
		existingCfg := loadProjectConfig(root)
		merged := existingCfg.DastURLs()
		seen := make(map[string]bool, len(merged))
		for _, u := range merged {
			seen[strings.ToLower(strings.TrimRight(u, "/"))] = true
		}
		addedAny := false
		for _, u := range patch.AddDastURLs {
			norm := strings.ToLower(strings.TrimRight(strings.TrimSpace(u), "/"))
			if norm == "" || seen[norm] {
				continue
			}
			seen[norm] = true
			merged = append(merged, strings.TrimSpace(u))
			addedAny = true
		}
		if addedAny {
			setScalar("dast", strings.Join(merged, ","))
		}
	}

	if patch.SetCompiler != nil {
		if *patch.SetCompiler {
			setScalar("compiler", "true")
		} else {
			setScalar("compiler", "false")
		}
	}

	if patch.CppCompileDB != "" {
		setScalar("cpp_compile_db", filepath.ToSlash(patch.CppCompileDB))
	}

	if patch.FailOn != "" {
		setScalar("fail_on", patch.FailOn)
	}

	// Merge exclude list items without duplicating existing ones.
	if len(patch.AddExcludes) > 0 {
		existingCfg := loadProjectConfig(root)
		seenEx := make(map[string]bool, len(existingCfg.Exclude))
		for _, ex := range existingCfg.Exclude {
			seenEx[strings.ToLower(strings.TrimPrefix(filepath.ToSlash(ex), "./"))] = true
		}
		var toAdd []string
		for _, ex := range patch.AddExcludes {
			norm := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(ex), "./"))
			if norm != "" && !seenEx[norm] {
				seenEx[norm] = true
				toAdd = append(toAdd, filepath.ToSlash(ex))
			}
		}
		if len(toAdd) > 0 {
			excludeIdx := -1
			insertAt := -1
			for i, ln := range lines {
				tr := strings.TrimSpace(ln)
				if strings.HasPrefix(strings.ToLower(tr), "exclude:") {
					excludeIdx = i
					insertAt = i + 1
					for j := i + 1; j < len(lines); j++ {
						sub := strings.TrimSpace(lines[j])
						if sub == "" || strings.HasPrefix(sub, "#") || strings.HasPrefix(sub, "- ") {
							if strings.HasPrefix(sub, "- ") {
								insertAt = j + 1
							}
							continue
						}
						break
					}
					break
				}
			}
			if excludeIdx >= 0 {
				var newEntries []string
				for _, item := range toAdd {
					newEntries = append(newEntries, "  - "+item)
				}
				tail := append([]string{}, lines[insertAt:]...)
				lines = append(lines[:insertAt], append(newEntries, tail...)...)
			} else {
				lines = append(lines, "", "exclude:")
				for _, item := range toAdd {
					lines = append(lines, "  - "+item)
				}
			}
			changed = true
		}
	}

	if !changed {
		return path, false, nil
	}

	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		return path, false, err
	}
	return path, true, nil
}

func applyConfigFilters(findings []Finding, cfg ProjectConfig) []Finding {
	if len(cfg.Exclude) == 0 && len(cfg.IgnoreRules) == 0 {
		return findings
	}
	ignoreSet := make(map[string]bool, len(cfg.IgnoreRules))
	for _, r := range cfg.IgnoreRules {
		ignoreSet[strings.ToLower(r)] = true
	}

	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if ignoreSet[strings.ToLower(f.RuleID)] {
			continue
		}
		excluded := false
		normFile := strings.ToLower(filepath.ToSlash(f.File))
		for _, ex := range cfg.Exclude {
			exLower := strings.ToLower(strings.TrimPrefix(ex, "./"))
			if strings.HasPrefix(normFile, exLower) || strings.Contains(normFile, "/"+exLower) {
				excluded = true
				break
			}
		}
		if !excluded {
			out = append(out, f)
		}
	}
	return out
}
