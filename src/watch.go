package main

import (
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

type fileStamp struct {
	Size    int64
	ModTime int64
}

// snapshotWorkspace records file timestamps/sizes for fast polling without external dependencies.
func snapshotWorkspace(root string, ig *ignoreMatcher) map[string]fileStamp {
	snap := make(map[string]fileStamp, 256)
	_ = walkCleanFiles(root, ig, func(path string, rel string, d fs.DirEntry) error {
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		snap[rel] = fileStamp{
			Size:    info.Size(),
			ModTime: info.ModTime().UnixNano(),
		}
		return nil
	})

	// Also track compile_commands.json inside common ignored build dirs so CMake rebuilds hot-reload.
	for _, cand := range []string{
		"build/compile_commands.json",
		"out/build/compile_commands.json",
		"cmake-build-debug/compile_commands.json",
		"cmake-build-release/compile_commands.json",
		"builddir/compile_commands.json",
	} {
		full := filepath.Join(root, filepath.FromSlash(cand))
		if info, err := os.Stat(full); err == nil && !info.IsDir() {
			snap[cand] = fileStamp{
				Size:    info.Size(),
				ModTime: info.ModTime().UnixNano(),
			}
		}
	}
	return snap
}

func diffSnapshots(prev, curr map[string]fileStamp) []string {
	var changed []string
	for k, v := range curr {
		if old, ok := prev[k]; !ok || old != v {
			changed = append(changed, k)
		}
	}
	for k := range prev {
		if _, ok := curr[k]; !ok {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	return changed
}

// enginesForChangedFiles returns the subset of engines affected by the given changed file paths.
// Returning nil means a full re-scan of all enabled engines is needed.
func enginesForChangedFiles(changed []string) map[string]bool {
	subset := make(map[string]bool)
	for _, rel := range changed {
		if isBastionConfigFile(rel) || isProjectConfigFile(rel) {
			return nil // Full rescan when config/manifest changes
		}
		base := strings.ToLower(filepath.Base(rel))
		ext := strings.ToLower(filepath.Ext(rel))

		// Dependency lockfiles / IaC trigger SCA
		switch base {
		case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock",
			"cargo.lock", "go.sum", "pom.xml", "build.gradle", "build.gradle.kts", "dockerfile":
			subset["trivy"] = true
			subset["osv-scanner"] = true
			subset["opengrep"] = true
			subset["gitleaks"] = true
		subset["hygiene"] = true
		subset["ls-lint"] = true
			continue
		}

		subset["gitleaks"] = true
		subset["hygiene"] = true
		subset["ls-lint"] = true
		switch ext {
		case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx":
			subset["biome"] = true
			subset["oxlint"] = true
			subset["opengrep"] = true
		case ".css", ".scss", ".less", ".json", ".jsonc":
			subset["biome"] = true
		case ".py", ".pyi":
			subset["ruff"] = true
			subset["opengrep"] = true
		case ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx":
			subset["cppcheck"] = true
			subset["opengrep"] = true
			subset["compiler"] = true
		case ".rs":
			subset["opengrep"] = true
			subset["compiler"] = true
		case ".go", ".java", ".html", ".htm":
			subset["opengrep"] = true
		case ".tf", ".tfvars", ".yml", ".yaml":
			subset["trivy"] = true
			subset["opengrep"] = true
		default:
			subset["opengrep"] = true
		}
	}
	return subset
}

// runWatchLoop continuously watches targetAbs, incrementally updates & hot-reloads .bastion.yml
// when project configs change, and runs fast targeted engine re-scans on file edits.
func runWatchLoop(opts ScanOptions, interval time.Duration) {
	if interval < 250*time.Millisecond {
		interval = 250 * time.Millisecond
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	fmt.Fprintf(os.Stderr, "\nBASTION v%s watch mode active on %s (poll=%s, Ctrl+C to stop)\n",
		version, opts.TargetAbs, interval)

	cache := make(map[string]EngineResult)
	var cachedHealth HealthMetrics

	// Initial full scan
	rep, results, health := executeScan(opts, nil, cache, cachedHealth)
	cache = results
	cachedHealth = health
	emitReport(rep, opts)

	ig := newIgnoreMatcher(opts.TargetAbs, opts.ProjCfg, opts.UseGitignore)
	prevSnap := snapshotWorkspace(opts.TargetAbs, ig)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			fmt.Fprintln(os.Stderr, "\nBASTION watch stopped.")
			return
		case <-ticker.C:
			currSnap := snapshotWorkspace(opts.TargetAbs, ig)
			changed := diffSnapshots(prevSnap, currSnap)
			if len(changed) == 0 {
				continue
			}

			// Brief debounce so multi-file saves settle into one scan pass.
			time.Sleep(250 * time.Millisecond)
			currSnap = snapshotWorkspace(opts.TargetAbs, ig)
			changed = diffSnapshots(prevSnap, currSnap)
			prevSnap = currSnap
			if len(changed) == 0 {
				continue
			}

			// Detect config file changes and hot-reload / incrementally update .bastion.yml.
			bastionEdited := false
			projCfgChanged := false
			for _, f := range changed {
				if isBastionConfigFile(f) {
					bastionEdited = true
				} else if isProjectConfigFile(f) {
					projCfgChanged = true
				}
			}

			if bastionEdited {
				opts.ProjCfg = loadProjectConfig(opts.TargetAbs)
				applyProjectConfigToOptions(&opts)
				ig = newIgnoreMatcher(opts.TargetAbs, opts.ProjCfg, opts.UseGitignore)
				fmt.Fprintf(os.Stderr, "\n[%s] Reloaded %s\n", time.Now().Format("15:04:05"), filepath.Base(opts.ProjCfg.Path))
			}

			if projCfgChanged && !opts.NoAutoConfig {
				updatedCfg, cfgChanges := syncProjectConfig(opts.TargetAbs, opts.ProjCfg, SyncOptions{
					Interactive: false,
					AutoAccept:  opts.AutoAccept,
					WatchMode:   true,
					Out:         os.Stderr,
				})
				opts.ProjCfg = updatedCfg
				applyProjectConfigToOptions(&opts)
				ig = newIgnoreMatcher(opts.TargetAbs, opts.ProjCfg, opts.UseGitignore)
				if len(cfgChanges) > 0 {
					// Refresh snapshot so our own .bastion.yml write doesn't trigger a redundant loop.
					prevSnap = snapshotWorkspace(opts.TargetAbs, ig)
				}
			}

			subset := enginesForChangedFiles(changed)
			preview := changed
			if len(preview) > 3 {
				preview = append(preview[:3], fmt.Sprintf("+%d more", len(changed)-3))
			}
			scope := "full"
			if subset != nil {
				var names []string
				for k := range subset {
					if opts.AllowEngine[k] {
						names = append(names, k)
					}
				}
				sort.Strings(names)
				if len(names) > 0 {
					scope = strings.Join(names, ",")
				}
			}
			fmt.Fprintf(os.Stderr, "\n[%s] Changed: %s -> rescanning (%s)...\n",
				time.Now().Format("15:04:05"), strings.Join(preview, ", "), scope)

			rep, results, health = executeScan(opts, subset, cache, cachedHealth)
			cache = results
			cachedHealth = health
			emitReport(rep, opts)
		}
	}
}
