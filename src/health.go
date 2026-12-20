package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var dupExts = map[string]bool{
	".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".mjs": true, ".cjs": true,
	".py": true, ".java": true, ".c": true, ".h": true, ".cpp": true, ".cc": true, ".hpp": true,
	".rs": true, ".go": true, ".css": true, ".scss": true,
}

// computeDuplication implements a SonarQube-style sliding-window copy-paste detector (window = 6 normalized lines).
func computeDuplication(root string, ig *ignoreMatcher) (dupPct float64, dupLines int, dupBlocks int) {
	const windowSize = 6

	type fileLines struct {
		path  string
		lines []string
	}
	var allFiles []fileLines
	totalCodeLines := 0

	_ = walkCleanFiles(root, ig, func(path string, rel string, d fs.DirEntry) error {
		if isGeneratedOrMinified(rel) {
			return nil
		}
		if !dupExts[strings.ToLower(filepath.Ext(d.Name()))] {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()

		var norm []string
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
		for sc.Scan() {
			s := strings.TrimSpace(sc.Text())
			// Ignore blank lines, single braces, and pure comment lines
			if len(s) < 3 || s == "{" || s == "}" || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "/*") || strings.HasPrefix(s, "*") {
				continue
			}
			norm = append(norm, s)
		}
		totalCodeLines += len(norm)
		if len(norm) >= windowSize {
			allFiles = append(allFiles, fileLines{path: path, lines: norm})
		}
		return nil
	})

	if totalCodeLines == 0 {
		return 0, 0, 0
	}

	type loc struct {
		fileIdx int
		start   int
	}
	buckets := make(map[string][]loc)
	for fi, fl := range allFiles {
		for i := 0; i <= len(fl.lines)-windowSize; i++ {
			chunk := strings.Join(fl.lines[i:i+windowSize], "\n")
			sum := sha256.Sum256([]byte(chunk))
			key := hex.EncodeToString(sum[:8])
			buckets[key] = append(buckets[key], loc{fileIdx: fi, start: i})
		}
	}

	marked := make([]map[int]bool, len(allFiles))
	for i := range marked {
		marked[i] = make(map[int]bool)
	}

	for _, locs := range buckets {
		if len(locs) < 2 {
			continue
		}
		dupBlocks++
		for _, l := range locs {
			for k := 0; k < windowSize; k++ {
				marked[l.fileIdx][l.start+k] = true
			}
		}
	}

	for _, m := range marked {
		dupLines += len(m)
	}
	dupPct = math.Round((float64(dupLines)/float64(totalCodeLines))*1000) / 10
	return dupPct, dupLines, dupBlocks
}

// runSCC collects LOC, total lines, and cyclomatic complexity across 200+ languages via boyter/scc,
// running the built-in copy-paste duplication detector in parallel.
func runSCC(binDir, target string, ig *ignoreMatcher) HealthMetrics {
	hm := HealthMetrics{}
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		hm.DuplicationPct, hm.DuplicatedLines, hm.DuplicatedBlocks = computeDuplication(target, ig)
	}()

	exe := filepath.Join(binDir, exeName("scc"))
	if _, err := os.Stat(exe); err == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			args := []string{"--format", "json", "--no-cocomo", "--exclude-dir", strings.Join(ig.skipDirNames(), ","), "--not-match", `(\.d\.ts|\.min\.(js|css)|\.bundle\.js|\.map)$`}
			if ig != nil && !ig.useGitignore {
				args = append(args, "--no-gitignore")
			}
			args = append(args, target)
			stdout, _, err := runCmdTimeout(exe, args, "", fastEngineTimeout)
			if err != nil && len(stdout) == 0 {
				return
			}
			var langs []struct {
				Name       string `json:"Name"`
				Lines      int    `json:"Lines"`
				Code       int    `json:"Code"`
				Complexity int    `json:"Complexity"`
			}
			if json.Unmarshal(bytes.TrimSpace(stdout), &langs) == nil {
				for _, l := range langs {
					hm.TotalLines += l.Lines
					hm.LinesOfCode += l.Code
					hm.Complexity += l.Complexity
				}
			}
		}()
	}

	wg.Wait()
	return hm
}
