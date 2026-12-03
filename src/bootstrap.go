package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func exeName(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

// resolveAssetDirs prefers local portable ./bin and ./semgrep-rules next to bastion binary,
// falling back to ~/.bastion/bin and ~/.bastion/semgrep-rules.
func resolveAssetDirs(exeDir string) (binDir, rulesRoot string) {
	localBin := filepath.Join(exeDir, "bin")
	localRules := filepath.Join(exeDir, "semgrep-rules")
	if _, err := os.Stat(filepath.Join(localBin, exeName("ruff"))); err == nil {
		return localBin, localRules
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return localBin, localRules
	}
	bHome := filepath.Join(home, ".bastion")
	return filepath.Join(bHome, "bin"), filepath.Join(bHome, "semgrep-rules")
}

type engineSpec struct {
	name     string
	repo     string
	match    func(name string) bool
	isDirect func() bool
	bin      string
	prefix   string // optional binary prefix inside archive (e.g. "oxlint", "opengrep")
	copyDLLs bool
}

func platformEngineSpecs() []engineSpec {
	goos := runtime.GOOS
	arch := runtime.GOARCH

	isWin := goos == "windows"
	isLinux := goos == "linux"
	isMac := goos == "darwin"
	isAMD64 := arch == "amd64"
	isARM64 := arch == "arm64"

	return []engineSpec{
		{
			name: "ruff", repo: "astral-sh/ruff", bin: exeName("ruff"),
			isDirect: func() bool { return false },
			match: func(n string) bool {
				if isWin && isAMD64 {
					return strings.Contains(n, "x86_64-pc-windows-msvc.zip")
				}
				if isLinux && isAMD64 {
					return strings.Contains(n, "x86_64-unknown-linux-gnu.tar.gz")
				}
				if isLinux && isARM64 {
					return strings.Contains(n, "aarch64-unknown-linux-gnu.tar.gz")
				}
				if isMac && isARM64 {
					return strings.Contains(n, "aarch64-apple-darwin.tar.gz")
				}
				if isMac && isAMD64 {
					return strings.Contains(n, "x86_64-apple-darwin.tar.gz")
				}
				return false
			},
		},
		{
			name: "biome", repo: "biomejs/biome", bin: exeName("biome"),
			isDirect: func() bool { return true },
			match: func(n string) bool {
				if isWin && isAMD64 {
					return n == "biome-win32-x64.exe"
				}
				if isWin && isARM64 {
					return n == "biome-win32-arm64.exe"
				}
				if isLinux && isAMD64 {
					return n == "biome-linux-x64"
				}
				if isLinux && isARM64 {
					return n == "biome-linux-arm64"
				}
				if isMac && isARM64 {
					return n == "biome-darwin-arm64"
				}
				if isMac && isAMD64 {
					return n == "biome-darwin-x64"
				}
				return false
			},
		},
		{
			name: "oxlint", repo: "oxc-project/oxc", bin: exeName("oxlint"), prefix: "oxlint",
			isDirect: func() bool { return false },
			match: func(n string) bool {
				if isWin && isAMD64 {
					return n == "oxlint-x86_64-pc-windows-msvc.zip"
				}
				if isWin && isARM64 {
					return n == "oxlint-aarch64-pc-windows-msvc.zip"
				}
				if isLinux && isAMD64 {
					return n == "oxlint-x86_64-unknown-linux-gnu.tar.gz"
				}
				if isLinux && isARM64 {
					return n == "oxlint-aarch64-unknown-linux-gnu.tar.gz"
				}
				if isMac && isARM64 {
					return n == "oxlint-aarch64-apple-darwin.tar.gz"
				}
				if isMac && isAMD64 {
					return n == "oxlint-x86_64-apple-darwin.tar.gz"
				}
				return false
			},
		},
		{
			name: "opengrep", repo: "opengrep/opengrep", bin: exeName("opengrep"), prefix: "opengrep", copyDLLs: true,
			isDirect: func() bool { return !isWin },
			match: func(n string) bool {
				if isWin {
					return n == "opengrep_windows_x86.zip"
				}
				if isLinux && isAMD64 {
					return n == "opengrep_linux_x86"
				}
				if isLinux && isARM64 {
					return n == "opengrep_linux_aarch64"
				}
				if isMac && isARM64 {
					return n == "opengrep_osx_arm64"
				}
				if isMac && isAMD64 {
					return n == "opengrep_osx_x86"
				}
				return false
			},
		},
		{
			name: "gitleaks", repo: "gitleaks/gitleaks", bin: exeName("gitleaks"),
			isDirect: func() bool { return false },
			match: func(n string) bool {
				archTag := "x64"
				if isARM64 {
					archTag = "arm64"
				}
				ext := ".tar.gz"
				if isWin {
					ext = ".zip"
				}
				return strings.Contains(n, "_"+goos+"_"+archTag+ext)
			},
		},
		{
			name: "trivy", repo: "aquasecurity/trivy", bin: exeName("trivy"),
			isDirect: func() bool { return false },
			match: func(n string) bool {
				if isWin && isAMD64 {
					return strings.HasSuffix(n, "_windows-64bit.zip")
				}
				if isLinux && isAMD64 {
					return strings.HasSuffix(n, "_Linux-64bit.tar.gz")
				}
				if isLinux && isARM64 {
					return strings.HasSuffix(n, "_Linux-ARM64.tar.gz")
				}
				if isMac && isARM64 {
					return strings.HasSuffix(n, "_macOS-ARM64.tar.gz")
				}
				if isMac && isAMD64 {
					return strings.HasSuffix(n, "_macOS-64bit.tar.gz")
				}
				return false
			},
		},
		{
			name: "osv-scanner", repo: "google/osv-scanner", bin: exeName("osv-scanner"),
			isDirect: func() bool { return true },
			match: func(n string) bool {
				suffix := goos + "_" + arch
				if isWin {
					suffix += ".exe"
				}
				return strings.HasSuffix(n, "osv-scanner_"+suffix)
			},
		},
		{
			name: "scc", repo: "boyter/scc", bin: exeName("scc"),
			isDirect: func() bool { return false },
			match: func(n string) bool {
				osTag := map[string]string{"windows": "Windows", "linux": "Linux", "darwin": "Darwin"}[goos]
				archTag := "x86_64"
				if isARM64 {
					archTag = "arm64"
				}
				return strings.Contains(n, "scc_"+osTag+"_"+archTag)
			},
		},
		{
			name: "nuclei", repo: "projectdiscovery/nuclei", bin: exeName("nuclei"),
			isDirect: func() bool { return false },
			match: func(n string) bool {
				osTag := goos
				if isMac {
					osTag = "macOS"
				}
				return strings.HasPrefix(n, "nuclei_") && strings.HasSuffix(n, "_"+osTag+"_"+arch+".zip")
			},
		},
		{
			name: "katana", repo: "projectdiscovery/katana", bin: exeName("katana"),
			isDirect: func() bool { return false },
			match: func(n string) bool {
				osTag := goos
				if isMac {
					osTag = "macOS"
				}
				return strings.HasPrefix(n, "katana_") && strings.HasSuffix(n, "_"+osTag+"_"+arch+".zip")
			},
		},
	}
}

func ensureCoreEngines(binDir, rulesRoot string, force bool) {
	if !force {
		if _, err := os.Stat(filepath.Join(binDir, exeName("ruff"))); err == nil {
			if _, err2 := os.Stat(rulesRoot); err2 == nil {
				return
			}
		}
	}
	_ = os.MkdirAll(binDir, 0755)
	client := &http.Client{Timeout: 120 * time.Second}

	specs := platformEngineSpecs()
	total := len(specs) + 1
	for i, spec := range specs {
		dest := filepath.Join(binDir, spec.bin)
		if !force {
			if _, err := os.Stat(dest); err == nil {
				continue
			}
		}
		fmt.Fprintf(os.Stderr, "[bastion] [%d/%d] Downloading %s (%s/%s)...\n", i+1, total, spec.name, runtime.GOOS, runtime.GOARCH)
		url, err := findReleaseAsset(client, spec.repo, spec.match)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[bastion] warning: %s: %v\n", spec.name, err)
			continue
		}
		if err := downloadAndExtractBinary(client, url, binDir, dest, spec.isDirect(), spec.bin, spec.prefix, spec.copyDLLs); err != nil {
			fmt.Fprintf(os.Stderr, "[bastion] warning: failed to install %s: %v\n", spec.name, err)
		}
	}

	if force || !dirExists(rulesRoot) {
		fmt.Fprintf(os.Stderr, "[bastion] [%d/%d] Downloading official semgrep-rules...\n", total, total)
		if err := downloadSemgrepRules(client, rulesRoot); err != nil {
			fmt.Fprintf(os.Stderr, "[bastion] warning: failed to install semgrep-rules: %v\n", err)
		}
	}
}

func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func findReleaseAsset(client *http.Client, repo string, match func(string) bool) (string, error) {
	req, _ := http.NewRequest("GET", "https://api.github.com/repos/"+repo+"/releases/latest", nil)
	req.Header.Set("User-Agent", "bastion-cli")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var rel struct {
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return "", err
	}
	for _, a := range rel.Assets {
		if match(a.Name) {
			return a.URL, nil
		}
	}
	return "", fmt.Errorf("no matching release asset for %s/%s", runtime.GOOS, runtime.GOARCH)
}

func matchesBinaryName(entryName, binName, prefix string) bool {
	base := filepath.Base(entryName)
	if base == binName {
		return true
	}
	if prefix != "" && strings.HasPrefix(base, prefix) {
		if runtime.GOOS == "windows" {
			return strings.HasSuffix(base, ".exe")
		}
		return !strings.Contains(base, ".")
	}
	return false
}

func downloadAndExtractBinary(client *http.Client, url, binDir, dest string, direct bool, binName, prefix string, copyDLLs bool) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if direct {
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, resp.Body)
		return err
	}

	tmp, err := os.CreateTemp("", "bastion-dl-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := io.Copy(tmp, resp.Body); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Close()

	if strings.HasSuffix(url, ".zip") {
		zr, err := zip.OpenReader(tmpPath)
		if err != nil {
			return err
		}
		defer zr.Close()
		found := false
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			base := filepath.Base(f.Name)
			target := ""
			if matchesBinaryName(f.Name, binName, prefix) {
				target = dest
				found = true
			} else if copyDLLs && strings.HasSuffix(strings.ToLower(base), ".dll") {
				target = filepath.Join(binDir, base)
			}
			if target != "" {
				rc, err := f.Open()
				if err != nil {
					return err
				}
				out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
				if err != nil {
					_ = rc.Close()
					return err
				}
				_, cpErr := io.Copy(out, rc)
				_ = out.Close()
				_ = rc.Close()
				if cpErr != nil {
					return cpErr
				}
			}
		}
		if !found {
			return fmt.Errorf("%s not found in zip", binName)
		}
		return nil
	}

	if strings.HasSuffix(url, ".tar.gz") || strings.HasSuffix(url, ".tgz") {
		f, err := os.Open(tmpPath)
		if err != nil {
			return err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if hdr.Typeflag == tar.TypeReg && matchesBinaryName(hdr.Name, binName, prefix) {
				out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
				if err != nil {
					return err
				}
				_, cpErr := io.Copy(out, tr)
				_ = out.Close()
				return cpErr
			}
		}
		return fmt.Errorf("%s not found in tar.gz", binName)
	}
	return fmt.Errorf("unsupported archive: %s", url)
}

func downloadSemgrepRules(client *http.Client, rulesRoot string) error {
	resp, err := client.Get("https://github.com/semgrep/semgrep-rules/archive/refs/heads/develop.tar.gz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gz.Close()

	keep := map[string]bool{
		"c": true, "cpp": true, "rust": true, "javascript": true, "typescript": true,
		"python": true, "java": true, "dockerfile": true, "html": true,
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		ext := strings.ToLower(filepath.Ext(hdr.Name))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		// Strip top-level "semgrep-rules-develop/" prefix
		parts := strings.SplitN(filepath.ToSlash(hdr.Name), "/", 3)
		if len(parts) < 3 || !keep[parts[1]] {
			continue
		}
		dest := filepath.Join(rulesRoot, parts[1], filepath.FromSlash(parts[2]))
		_ = os.MkdirAll(filepath.Dir(dest), 0755)
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			return err
		}
		_, _ = io.Copy(out, tr)
		_ = out.Close()
	}
	return nil
}
