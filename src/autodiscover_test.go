package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func TestDiscoverProjectMultiStack(t *testing.T) {
	tmp := t.TempDir()

	writeTestFile(t, tmp, "frontend/vite.config.ts", `
export default {
  server: {
    port: 5174,
    proxy: {
      '/api': { target: 'http://localhost:8081' }
    }
  },
  build: { outDir: 'dist-web' }
}
`)
	writeTestFile(t, tmp, "backend/pyproject.toml", `
[project]
dependencies = ["fastapi", "uvicorn"]
`)
	writeTestFile(t, tmp, "CMakeLists.txt", `
cmake_minimum_required(VERSION 3.20)
set(CMAKE_CXX_STANDARD 20)
`)
	writeTestFile(t, tmp, "build/compile_commands.json", `[]`)
	writeTestFile(t, tmp, "docker-compose.yml", `
services:
  db:
    ports:
      - "5432:5432"
  api:
    ports:
      - "9000:8000"
`)
	writeTestFile(t, tmp, ".env.local", `
VITE_API_URL=http://127.0.0.1:8082
PROD_API_URL=https://api.example.com
`)

	disc := discoverProject(tmp)

	if disc.CppCompileDB != "build/compile_commands.json" {
		t.Fatalf("expected build/compile_commands.json, got %q", disc.CppCompileDB)
	}
	if disc.CppStandard != "c++20" {
		t.Fatalf("expected c++20, got %q", disc.CppStandard)
	}

	gotURLs := make(map[string]bool)
	for _, u := range disc.URLs {
		gotURLs[u.URL] = true
	}
	for _, want := range []string{
		"http://localhost:5174",
		"http://localhost:8081",
		"http://localhost:8000",
		"http://localhost:9000",
		"http://127.0.0.1:8082",
	} {
		if !gotURLs[want] {
			t.Errorf("expected discovered URL %s, got %+v", want, disc.URLs)
		}
	}
	if gotURLs["http://localhost:5432"] {
		t.Errorf("should not auto-suggest postgres DB port 5432 for DAST")
	}
	if gotURLs["https://api.example.com"] {
		t.Errorf("should not auto-suggest external production URL for DAST")
	}

	if !sliceContainsFold(disc.Excludes, "frontend/dist-web/") {
		t.Errorf("expected frontend/dist-web/ in excludes, got %v", disc.Excludes)
	}
}

func TestMergeProjectConfigPreservesManualEdits(t *testing.T) {
	tmp := t.TempDir()

	initial := `# My team config
fail_on: high
dast: http://localhost:5173
ignore_rules:
  - custom-rule-1

exclude:
  - legacy/
`
	writeTestFile(t, tmp, ".bastion.yml", initial)

	tVal := true
	_, updated, err := mergeProjectConfig(tmp, ConfigPatch{
		AddDastURLs:  []string{"http://localhost:5173", "http://localhost:8000"},
		SetCompiler:  &tVal,
		CppCompileDB: "build/compile_commands.json",
		AddExcludes:  []string{"legacy/", "dist-web/"},
	})
	if err != nil {
		t.Fatalf("mergeProjectConfig error: %v", err)
	}
	if !updated {
		t.Fatalf("expected updated=true")
	}

	raw, _ := os.ReadFile(filepath.Join(tmp, ".bastion.yml"))
	text := string(raw)
	if !strings.Contains(text, "# My team config") {
		t.Errorf("lost user comment:\n%s", text)
	}
	if !strings.Contains(text, "custom-rule-1") {
		t.Errorf("lost ignore_rules:\n%s", text)
	}

	cfg := loadProjectConfig(tmp)
	if cfg.FailOn != "high" {
		t.Errorf("expected fail_on=high, got %q", cfg.FailOn)
	}
	if cfg.Dast != "http://localhost:5173,http://localhost:8000" {
		t.Errorf("unexpected merged dast: %q", cfg.Dast)
	}
	if !cfg.Compiler || cfg.CppCompileDB != "build/compile_commands.json" {
		t.Errorf("expected compiler=true & cpp_compile_db, got %+v", cfg)
	}
	if len(cfg.Exclude) != 2 {
		t.Errorf("expected 2 excludes without duplicates, got %v", cfg.Exclude)
	}
}

func TestIncrementalSyncInteractiveAndDelta(t *testing.T) {
	tmp := t.TempDir()
	writeTestFile(t, tmp, "vite.config.ts", `export default { server: { port: 5173 } }`)

	// First run: user answers "n" to DAST URL
	var out1 bytes.Buffer
	cfg := loadProjectConfig(tmp)
	cfg, changes := syncProjectConfig(tmp, cfg, SyncOptions{
		Interactive: true,
		In:          strings.NewReader("n\n"),
		Out:         &out1,
	})
	if len(changes) != 0 {
		t.Errorf("expected no changes when declined, got %v", changes)
	}

	// Second run with no new configs: should NOT prompt again!
	var out2 bytes.Buffer
	cfg, _ = syncProjectConfig(tmp, cfg, SyncOptions{
		Interactive: true,
		In:          strings.NewReader(""),
		Out:         &out2,
	})
	if out2.Len() != 0 {
		t.Errorf("expected zero prompt output on second run with no delta, got:\n%s", out2.String())
	}

	// Now developer adds a C++ CMake + compile_commands.json & Python FastAPI backend during development
	writeTestFile(t, tmp, "build/compile_commands.json", `[]`)
	writeTestFile(t, tmp, "pyproject.toml", `dependencies = ["fastapi"]`)

	// Third run: should ONLY prompt for the newly added FastAPI URL and C++ compiler checks (not Vite 5173!)
	var out3 bytes.Buffer
	cfg, changes = syncProjectConfig(tmp, cfg, SyncOptions{
		Interactive: true,
		In:          strings.NewReader("y\ny\n"),
		Out:         &out3,
	})
	if strings.Contains(out3.String(), "5173") {
		t.Errorf("should not re-prompt for declined 5173 URL:\n%s", out3.String())
	}
	if !strings.Contains(out3.String(), "8000") {
		t.Errorf("expected prompt for newly detected FastAPI 8000 URL:\n%s", out3.String())
	}
	if cfg.Dast != "http://localhost:8000" || !cfg.Compiler || cfg.CppCompileDB != "build/compile_commands.json" {
		t.Errorf("unexpected updated config after delta sync: %+v (changes=%v)", cfg, changes)
	}
}

func TestEnginesForChangedFiles(t *testing.T) {
	py := enginesForChangedFiles([]string{"backend/app.py"})
	if !py["ruff"] || !py["opengrep"] || py["biome"] {
		t.Errorf("unexpected engines for python file: %v", py)
	}

	ts := enginesForChangedFiles([]string{"src/App.tsx"})
	if !ts["biome"] || !ts["oxlint"] || ts["ruff"] {
		t.Errorf("unexpected engines for tsx file: %v", ts)
	}

	cpp := enginesForChangedFiles([]string{"src/main.cpp"})
	if !cpp["cppcheck"] || !cpp["compiler"] || cpp["ruff"] {
		t.Errorf("unexpected engines for cpp file: %v", cpp)
	}

	if full := enginesForChangedFiles([]string{"vite.config.ts"}); full != nil {
		t.Errorf("expected nil (full rescan) for vite.config.ts, got %v", full)
	}
	if full := enginesForChangedFiles([]string{".bastion.yml"}); full != nil {
		t.Errorf("expected nil (full rescan) for .bastion.yml, got %v", full)
	}
}
