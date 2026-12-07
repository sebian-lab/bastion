package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// SyncState remembers previously seen/declined auto-discoveries in .bastion/sync-state.json
// so Bastion only prompts or updates incrementally when something new appears.
type SyncState struct {
	Initialized      bool     `json:"initialized"`
	SeenURLs         []string `json:"seen_urls,omitempty"`
	DeclinedURLs     []string `json:"declined_urls,omitempty"`
	SeenCppCompileDB string   `json:"seen_cpp_compile_db,omitempty"`
	DeclinedCompiler bool     `json:"declined_compiler,omitempty"`
	SeenExcludes     []string `json:"seen_excludes,omitempty"`
	SeenConfigs      []string `json:"seen_configs,omitempty"`
}

type SyncOptions struct {
	Interactive bool
	AutoAccept  bool
	ForceInit   bool
	WatchMode   bool
	In          io.Reader
	Out         io.Writer
}

func isInteractiveTerminal() bool {
	if os.Getenv("CI") != "" || os.Getenv("GITHUB_ACTIONS") != "" {
		return false
	}
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func bastionStateDir(root string) string {
	// Reuse .BASTION if it already exists on case-sensitive filesystems; otherwise prefer .bastion.
	upper := filepath.Join(root, ".BASTION")
	if info, err := os.Stat(upper); err == nil && info.IsDir() {
		return upper
	}
	return filepath.Join(root, ".bastion")
}

func syncStatePath(root string) string {
	return filepath.Join(bastionStateDir(root), "sync-state.json")
}

func loadSyncState(root string) SyncState {
	var st SyncState
	data, err := os.ReadFile(syncStatePath(root))
	if err != nil {
		return st
	}
	_ = json.Unmarshal(data, &st)
	return st
}

func saveSyncState(root string, st SyncState) error {
	dir := bastionStateDir(root)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(syncStatePath(root), append(data, '\n'), 0644)
}

func sliceContainsFold(list []string, item string) bool {
	target := strings.ToLower(strings.TrimRight(strings.TrimSpace(item), "/"))
	for _, x := range list {
		if strings.ToLower(strings.TrimRight(strings.TrimSpace(x), "/")) == target {
			return true
		}
	}
	return false
}

func appendUniqueFold(list []string, item string) []string {
	if item == "" || sliceContainsFold(list, item) {
		return list
	}
	return append(list, item)
}

// syncProjectConfig runs project auto-discovery, detects newly added configs/URLs/C++ build DBs,
// optionally prompts the user in TTY (or auto-merges with --yes / --watch), and incrementally
// updates .bastion.yml without overwriting manual edits.
func syncProjectConfig(root string, cfg ProjectConfig, opts SyncOptions) (ProjectConfig, []string) {
	if !cfg.AutoUpdateEnabled() && !opts.ForceInit {
		return cfg, nil
	}
	if opts.In == nil {
		opts.In = os.Stdin
	}
	if opts.Out == nil {
		opts.Out = os.Stderr
	}

	disc := discoverProject(root)
	state := loadSyncState(root)

	// Compute deltas: only items not already configured and not previously declined.
	existingURLs := cfg.DastURLs()
	var newURLs []DiscoveredURL
	for _, u := range disc.URLs {
		if sliceContainsFold(existingURLs, u.URL) {
			continue
		}
		if !opts.ForceInit && sliceContainsFold(state.DeclinedURLs, u.URL) {
			continue
		}
		newURLs = append(newURLs, u)
	}

	newCppDB := ""
	if disc.CppCompileDB != "" && !strings.EqualFold(cfg.CppCompileDB, disc.CppCompileDB) {
		newCppDB = disc.CppCompileDB
	}

	suggestCompiler := (disc.CppCompileDB != "" || disc.HasCargo) && !cfg.Compiler && (opts.ForceInit || !state.DeclinedCompiler)

	var newExcludes []string
	for _, ex := range disc.Excludes {
		if sliceContainsFold(cfg.Exclude, ex) {
			continue
		}
		if !opts.ForceInit && sliceContainsFold(state.SeenExcludes, ex) {
			continue
		}
		newExcludes = append(newExcludes, ex)
	}

	hasDelta := len(newURLs) > 0 || newCppDB != "" || suggestCompiler || len(newExcludes) > 0
	if !hasDelta && !opts.ForceInit {
		return cfg, nil
	}

	// Non-interactive without --yes and not --watch: apply safe in-memory C++ DB without touching disk.
	if !opts.Interactive && !opts.AutoAccept && !opts.WatchMode {
		if newCppDB != "" && cfg.CppCompileDB == "" {
			cfg.CppCompileDB = newCppDB
		}
		return cfg, nil
	}

	var patch ConfigPatch
	var changes []string
	reader := bufio.NewReader(opts.In)

	askYesNo := func(question string, defaultYes bool) bool {
		suffix := "[Y/n]"
		if !defaultYes {
			suffix = "[y/N]"
		}
		fmt.Fprintf(opts.Out, "  %s %s: ", question, suffix)
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			return defaultYes
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans == "" {
			return defaultYes
		}
		return ans == "y" || ans == "yes"
	}

	if opts.Interactive && !opts.AutoAccept {
		header := "Bastion detected project configuration"
		if cfg.Path != "" && state.Initialized {
			header = "Bastion detected new project configuration"
		}
		fmt.Fprintf(opts.Out, "\n%s:\n", header)
		if len(disc.Stacks) > 0 {
			fmt.Fprintf(opts.Out, "  Stacks:  %s\n", strings.Join(disc.Stacks, ", "))
		}
		if len(disc.ConfigFiles) > 0 {
			fmt.Fprintf(opts.Out, "  Configs: %s\n", strings.Join(disc.ConfigFiles, ", "))
		}

		// 1. Live DAST URLs (Vite, FastAPI/Flask/Django, Docker, .env)
		if len(newURLs) > 0 {
			var labels []string
			var rawURLs []string
			for _, u := range newURLs {
				labels = append(labels, fmt.Sprintf("%s (%s)", u.URL, u.Source))
				rawURLs = append(rawURLs, u.URL)
			}
			fmt.Fprintf(opts.Out, "  URLs:    %s\n", strings.Join(labels, ", "))
			if askYesNo("Save detected URL(s) to .bastion.yml for DAST?", false) {
				patch.AddDastURLs = rawURLs
				changes = append(changes, "dast="+strings.Join(rawURLs, ","))
				for _, u := range rawURLs {
					state.SeenURLs = appendUniqueFold(state.SeenURLs, u)
				}
			} else {
				for _, u := range rawURLs {
					state.DeclinedURLs = appendUniqueFold(state.DeclinedURLs, u)
				}
			}
		}

		// 2. C/C++ compile_commands.json & compiler checks
		if newCppDB != "" {
			patch.CppCompileDB = newCppDB
			state.SeenCppCompileDB = newCppDB
			changes = append(changes, "cpp_compile_db="+newCppDB)
		}
		if suggestCompiler {
			reason := "C/C++ compile_commands.json"
			if disc.HasCargo && disc.CppCompileDB == "" {
				reason = "Cargo.toml"
			} else if disc.HasCargo && disc.CppCompileDB != "" {
				reason = "C/C++ compile_commands.json & Cargo.toml"
			}
			if askYesNo(fmt.Sprintf("Detected %s. Enable compiler checks (clang-tidy/clippy) by default?", reason), true) {
				t := true
				patch.SetCompiler = &t
				changes = append(changes, "compiler=true")
			} else {
				state.DeclinedCompiler = true
			}
		}

		// 3. Build output excludes
		if len(newExcludes) > 0 {
			patch.AddExcludes = newExcludes
			changes = append(changes, "exclude+="+strings.Join(newExcludes, ","))
			for _, ex := range newExcludes {
				state.SeenExcludes = appendUniqueFold(state.SeenExcludes, ex)
			}
		}

		if opts.ForceInit && cfg.Path == "" {
			patch.EnsureExists = true
		}
	} else {
		// AutoAccept (--yes) or WatchMode incremental hot-update
		if newCppDB != "" {
			patch.CppCompileDB = newCppDB
			state.SeenCppCompileDB = newCppDB
			changes = append(changes, "cpp_compile_db="+newCppDB)
		}
		if suggestCompiler && opts.AutoAccept {
			t := true
			patch.SetCompiler = &t
			changes = append(changes, "compiler=true")
		}
		if len(newExcludes) > 0 {
			patch.AddExcludes = newExcludes
			changes = append(changes, "exclude+="+strings.Join(newExcludes, ","))
			for _, ex := range newExcludes {
				state.SeenExcludes = appendUniqueFold(state.SeenExcludes, ex)
			}
		}
		// In --yes mode, add all newly detected URLs; in --watch mode, add new URLs automatically
		// if DAST is already configured or if a new Vite/Python/Docker config was just added.
		if len(newURLs) > 0 && (opts.AutoAccept || cfg.Dast != "") {
			var rawURLs []string
			for _, u := range newURLs {
				rawURLs = append(rawURLs, u.URL)
				state.SeenURLs = appendUniqueFold(state.SeenURLs, u.URL)
			}
			patch.AddDastURLs = rawURLs
			changes = append(changes, "dast+="+strings.Join(rawURLs, ","))
		}
		if opts.ForceInit && cfg.Path == "" {
			patch.EnsureExists = true
		}
	}

	state.Initialized = true
	for _, cf := range disc.ConfigFiles {
		state.SeenConfigs = appendUniqueFold(state.SeenConfigs, cf)
	}

	if len(changes) > 0 || patch.EnsureExists {
		if cfgPath, updated, err := mergeProjectConfig(root, patch); err == nil && updated {
			fmt.Fprintf(opts.Out, "  -> Updated %s (%s)\n", filepath.Base(cfgPath), strings.Join(changes, ", "))
			cfg = loadProjectConfig(root)
		}
	}
	_ = saveSyncState(root, state)

	return cfg, changes
}
