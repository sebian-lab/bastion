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

// resolveAssetDirs prefers local portable ./bin and ./semgrep-rules next to codeguard binary,
// falling back to ~/.codeguard/bin and ~/.codeguard/semgrep-rules.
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
	cgHome := filepath.Join(home, ".codeguard")
	return filepath.Join(cgHome, "bin"), filepath.Join(cgHome, "semgrep-rules")
}

type engineSpec struct {
	name   string
	repo   string
	match  func(name string) bool
	direct bool
	bin    string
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
			name: "gitleaks", repo: "gitleaks/gitleaks", bin: exeName("gitleaks"),
			match: func(n string) bool {
				osTag := goos
				archTag := "x64"
				if isARM64 {
					archTag = "arm64"
				}
				ext := ".tar.gz"
				if isWin {
					ext = ".zip"
				}
				return strings.Contains(n, "_"+osTag+"_"+archTag+ext)
			},
		},
		{
			name: "scc", repo: "boyter/scc", bin: exeName("scc"),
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
			name: "osv-scanner", repo: "google/osv-scanner", bin: exeName("osv-scanner"), direct: true,
			match: func(n string) bool {
				suffix := goos + "_" + arch
				if isWin {
					suffix += ".exe"
				}
				return strings.HasSuffix(n, "osv-scanner_"+suffix)
			},
		},
	}
}

func ensureCoreEngines(binDir string, force bool) {
	if !force {
		if _, err := os.Stat(filepath.Join(binDir, exeName("ruff"))); err == nil {
			return
		}
	}
	_ = os.MkdirAll(binDir, 0755)
	client := &http.Client{Timeout: 60 * time.Second}

	for _, spec := range platformEngineSpecs() {
		dest := filepath.Join(binDir, spec.bin)
		if !force {
			if _, err := os.Stat(dest); err == nil {
				continue
			}
		}
		fmt.Fprintf(os.Stderr, "[codeguard] Bootstrapping %s (%s/%s)...\n", spec.name, runtime.GOOS, runtime.GOARCH)
		url, err := findReleaseAsset(client, spec.repo, spec.match)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[codeguard] warning: %s: %v\n", spec.name, err)
			continue
		}
		if err := downloadAndExtractBinary(client, url, dest, spec.direct, spec.bin); err != nil {
			fmt.Fprintf(os.Stderr, "[codeguard] warning: failed to install %s: %v\n", spec.name, err)
		}
	}
}

func findReleaseAsset(client *http.Client, repo string, match func(string) bool) (string, error) {
	req, _ := http.NewRequest("GET", "https://api.github.com/repos/"+repo+"/releases/latest", nil)
	req.Header.Set("User-Agent", "codeguard-cli")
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

func downloadAndExtractBinary(client *http.Client, url, dest string, direct bool, binName string) error {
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

	tmp, err := os.CreateTemp("", "cg-dl-*")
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
		for _, f := range zr.File {
			if filepath.Base(f.Name) == binName {
				rc, err := f.Open()
				if err != nil {
					return err
				}
				defer rc.Close()
				out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
				if err != nil {
					return err
				}
				defer out.Close()
				_, err = io.Copy(out, rc)
				return err
			}
		}
		return fmt.Errorf("%s not found in zip", binName)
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
			if filepath.Base(hdr.Name) == binName {
				out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
				if err != nil {
					return err
				}
				defer out.Close()
				_, err = io.Copy(out, tr)
				return err
			}
		}
		return fmt.Errorf("%s not found in tar.gz", binName)
	}
	return fmt.Errorf("unsupported archive: %s", url)
}
