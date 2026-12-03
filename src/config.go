package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

type ProjectConfig struct {
	FailOn      string
	Format      string
	Dast        string
	DastHeader  string
	Offline     bool
	Exclude     []string
	IgnoreRules []string
}

// loadProjectConfig parses .codeguard.yml (or .codeguard.yaml) from target root using Go stdlib.
func loadProjectConfig(root string) ProjectConfig {
	var cfg ProjectConfig
	var path string
	for _, name := range []string{".codeguard.yml", ".codeguard.yaml"} {
		p := filepath.Join(root, name)
		if _, err := os.Stat(p); err == nil {
			path = p
			break
		}
	}
	if path == "" {
		return cfg
	}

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
		}
	}
	return cfg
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
