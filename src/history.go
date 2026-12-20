package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func computeFingerprint(root string, f Finding, lineCache map[string][]string) string {
	lineContent := ""
	if f.File != "" && f.Line > 0 {
		lines, ok := lineCache[f.File]
		if !ok {
			full := filepath.Join(root, filepath.FromSlash(f.File))
			if file, err := os.Open(full); err == nil {
				sc := bufio.NewScanner(file)
				sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
				for sc.Scan() {
					lines = append(lines, sc.Text())
				}
				_ = file.Close()
			}
			if lineCache != nil {
				lineCache[f.File] = lines
			}
		}
		if f.Line-1 < len(lines) {
			lineContent = strings.TrimSpace(lines[f.Line-1])
		}
	}
	raw := fmt.Sprintf("%s|%s|%s|%s", strings.ToLower(f.File), f.RuleID, f.Category, lineContent)
	sum := sha1.Sum([]byte(raw))
	return hex.EncodeToString(sum[:8])
}

func attachFingerprints(root string, findings []Finding) []Finding {
	cache := make(map[string][]string)
	for i := range findings {
		findings[i].Fingerprint = computeFingerprint(root, findings[i], cache)
	}
	return findings
}

func gitInfo(root string) (commit, branch string) {
	commit = "local"
	branch = "local"
	if out, _, err := runCmd("git", []string{"rev-parse", "--short", "HEAD"}, root); err == nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			commit = s
		}
	}
	if out, _, err := runCmd("git", []string{"rev-parse", "--abbrev-ref", "HEAD"}, root); err == nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			branch = s
		}
	}
	return commit, branch
}

func historyPath(root string) string {
	return filepath.Join(bastionStateDir(root), "history.jsonl")
}

func loadHistory(root string) []HistoryEntry {
	p := historyPath(root)
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()

	var entries []HistoryEntry
	sc := bufio.NewScanner(f)
	// Allow long lines for fingerprint arrays
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e HistoryEntry
		if json.Unmarshal([]byte(line), &e) == nil {
			entries = append(entries, e)
		}
	}
	return entries
}

func saveHistoryEntry(root string, rep Report) error {
	dir := bastionStateDir(root)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	commit, branch := gitInfo(root)
	fps := make([]string, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		if f.Fingerprint != "" {
			fps = append(fps, f.Fingerprint)
		}
	}
	entry := HistoryEntry{
		Timestamp:      rep.Timestamp,
		Commit:         commit,
		Branch:         branch,
		Score:          rep.Summary.Score,
		Grade:          rep.Summary.Grade,
		TotalFindings:  rep.Summary.TotalFindings,
		BySeverity:     rep.Summary.BySeverity,
		DuplicationPct: rep.Health.DuplicationPct,
		Fingerprints:   fps,
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(historyPath(root), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// filterNewOnly keeps only findings not present in the latest saved history baseline,
// or if no history exists, findings in files touched in the working tree (git status).
func filterNewOnly(root string, findings []Finding, history []HistoryEntry) []Finding {
	if len(history) > 0 {
		last := history[len(history)-1]
		known := make(map[string]bool, len(last.Fingerprints))
		for _, fp := range last.Fingerprints {
			known[fp] = true
		}
		var out []Finding
		for _, f := range findings {
			if !known[f.Fingerprint] {
				out = append(out, f)
			}
		}
		return out
	}

	// Fallback when no baseline exists yet: filter to modified/untracked git files if inside a git repo
	outBytes, _, err := runCmd("git", []string{"status", "--porcelain"}, root)
	if err != nil {
		return findings
	}
	dirty := make(map[string]bool)
	for _, line := range strings.Split(string(outBytes), "\n") {
		if len(line) > 3 {
			p := strings.TrimSpace(line[3:])
			if idx := strings.Index(p, " -> "); idx >= 0 {
				p = p[idx+4:]
			}
			dirty[filepath.ToSlash(strings.Trim(p, `"`))] = true
		}
	}
	if len(dirty) == 0 {
		return findings
	}
	var filtered []Finding
	for _, f := range findings {
		if dirty[f.File] {
			filtered = append(filtered, f)
		}
	}
	return filtered
}
