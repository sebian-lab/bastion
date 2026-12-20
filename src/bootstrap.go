package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxBinaryBytes   = 250 * 1024 * 1024 // 250 MB cap against zip/tar bombs
	maxRuleFileBytes = 2 * 1024 * 1024   // 2 MB cap per YAML rule file
	maxChecksumBytes = 1 * 1024 * 1024   // 1 MB cap for checksums.txt
)

var allowedDownloadHosts = map[string]bool{
	"github.com":                           true,
	"api.github.com":                       true,
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
	"codeload.github.com":                  true,
	"raw.githubusercontent.com":            true,
}

func validateDownloadURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("insecure download scheme %q (https required)", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if !allowedDownloadHosts[host] {
		return fmt.Errorf("untrusted download host %q", host)
	}
	return nil
}

func newSecureHTTPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		Proxy: http.ProxyFromEnvironment,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return validateDownloadURL(req.URL.String())
		},
	}
}

// safeJoin joins base and rel and guarantees the resulting path cannot escape base (Zip-Slip / Tar-Slip guard).
func safeJoin(base, rel string) (string, error) {
	cleanBase := filepath.Clean(base)
	dest := filepath.Clean(filepath.Join(cleanBase, filepath.FromSlash(rel)))
	r, err := filepath.Rel(cleanBase, dest)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) || filepath.IsAbs(r) {
		return "", fmt.Errorf("archive entry escapes destination directory: %q", rel)
	}
	return dest, nil
}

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

type releaseAsset struct {
	Name   string
	URL    string
	SHA256 string // lowercase hex if available from GitHub digest or checksums asset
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
		{
			name: "ls-lint", repo: "loeffel-io/ls-lint", bin: exeName("ls-lint"),
			isDirect: func() bool { return true },
			match: func(n string) bool {
				want := "ls-lint-" + goos + "-" + arch
				if isWin {
					want += ".exe"
				}
				return n == want
			},
		},
	}
}

func ensureCoreEngines(binDir, rulesRoot string, force bool) {
	if !force {
		if _, err := os.Stat(filepath.Join(binDir, exeName("ruff"))); err == nil {
			if _, err2 := os.Stat(filepath.Join(binDir, exeName("ls-lint"))); err2 == nil {
				if _, err3 := os.Stat(rulesRoot); err3 == nil {
					return
				}
			}
		}
	}
	_ = os.MkdirAll(binDir, 0755)
	client := newSecureHTTPClient(120 * time.Second)

	specs := platformEngineSpecs()
	total := len(specs) + 1
	var doneCount int32
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5) // up to 5 concurrent verified downloads

	for _, spec := range specs {
		spec := spec
		dest := filepath.Join(binDir, spec.bin)
		if !force {
			if _, err := os.Stat(dest); err == nil {
				atomic.AddInt32(&doneCount, 1)
				continue
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			idx := atomic.AddInt32(&doneCount, 1)
			fmt.Fprintf(os.Stderr, "[bastion] [%d/%d] Downloading %s (%s/%s)...\n", idx, total, spec.name, runtime.GOOS, runtime.GOARCH)
			asset, err := findReleaseAsset(client, spec.repo, spec.match)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[bastion] warning: %s: %v\n", spec.name, err)
				return
			}
			if err := downloadAndExtractBinary(client, asset, binDir, dest, spec.isDirect(), spec.bin, spec.prefix, spec.copyDLLs); err != nil {
				fmt.Fprintf(os.Stderr, "[bastion] warning: failed to install %s: %v\n", spec.name, err)
			}
		}()
	}

	if force || !dirExists(rulesRoot) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			idx := atomic.AddInt32(&doneCount, 1)
			fmt.Fprintf(os.Stderr, "[bastion] [%d/%d] Downloading official semgrep-rules...\n", idx, total)
			if err := downloadSemgrepRules(client, rulesRoot); err != nil {
				fmt.Fprintf(os.Stderr, "[bastion] warning: failed to install semgrep-rules: %v\n", err)
			}
		}()
	}
	wg.Wait()
}

func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func parseChecksumForAsset(body io.Reader, assetName string) string {
	sc := bufio.NewScanner(io.LimitReader(body, maxChecksumBytes))
	targetLower := strings.ToLower(assetName)
	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) == 0 {
			continue
		}
		hash := strings.ToLower(fields[0])
		if len(hash) != 64 {
			continue
		}
		if _, err := hex.DecodeString(hash); err != nil {
			continue
		}
		if len(fields) == 1 {
			return hash
		}
		fname := strings.TrimPrefix(fields[len(fields)-1], "*")
		fname = filepath.Base(fname)
		if strings.ToLower(fname) == targetLower {
			return hash
		}
	}
	return ""
}

func fetchChecksumFromURL(client *http.Client, rawURL, assetName string) string {
	if err := validateDownloadURL(rawURL); err != nil {
		return ""
	}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "bastion-cli")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	return parseChecksumForAsset(resp.Body, assetName)
}

func findReleaseAsset(client *http.Client, repo string, match func(string) bool) (releaseAsset, error) {
	apiURL := "https://api.github.com/repos/" + repo + "/releases/latest"
	if err := validateDownloadURL(apiURL); err != nil {
		return releaseAsset{}, err
	}
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return releaseAsset{}, err
	}
	req.Header.Set("User-Agent", "bastion-cli")
	resp, err := client.Do(req)
	if err != nil {
		return releaseAsset{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return releaseAsset{}, fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}
	var rel struct {
		Assets []struct {
			Name   string `json:"name"`
			URL    string `json:"browser_download_url"`
			Digest string `json:"digest"` // GitHub native sha256:<hex>
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&rel); err != nil {
		return releaseAsset{}, err
	}

	var matched releaseAsset
	var checksumURLs []string
	for _, a := range rel.Assets {
		lower := strings.ToLower(a.Name)
		if strings.Contains(lower, "checksum") || strings.Contains(lower, "sha256") {
			checksumURLs = append(checksumURLs, a.URL)
		}
		if matched.URL == "" && match(a.Name) {
			if err := validateDownloadURL(a.URL); err != nil {
				return releaseAsset{}, err
			}
			matched = releaseAsset{
				Name: a.Name,
				URL:  a.URL,
			}
			if strings.HasPrefix(strings.ToLower(a.Digest), "sha256:") {
				h := strings.ToLower(strings.TrimPrefix(strings.ToLower(a.Digest), "sha256:"))
				if len(h) == 64 {
					matched.SHA256 = h
				}
			}
		}
	}
	if matched.URL == "" {
		return releaseAsset{}, fmt.Errorf("no matching release asset for %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	// Fallback to release checksums.txt / *.sha256 asset if GitHub digest wasn't populated.
	if matched.SHA256 == "" {
		for _, cURL := range checksumURLs {
			if h := fetchChecksumFromURL(client, cURL, matched.Name); h != "" {
				matched.SHA256 = h
				break
			}
		}
	}
	return matched, nil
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

func verifySHA256(actualHex, expectedHex string) error {
	if expectedHex == "" {
		return nil
	}
	a := []byte(strings.ToLower(strings.TrimSpace(actualHex)))
	e := []byte(strings.ToLower(strings.TrimSpace(expectedHex)))
	if len(a) != len(e) || subtle.ConstantTimeCompare(a, e) != 1 {
		return fmt.Errorf("SHA-256 checksum mismatch: got %s, expected %s", actualHex, expectedHex)
	}
	return nil
}

// atomicWriteFile writes data from r (capped at limit bytes) into a temp file beside dest,
// then atomically renames it into place so partial writes never corrupt binaries.
func atomicWriteFile(dest string, r io.Reader, perm os.FileMode, limit int64) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".bastion-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	limited := io.LimitReader(r, limit+1)
	n, err := io.Copy(tmp, limited)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	if n > limit {
		_ = tmp.Close()
		return fmt.Errorf("file exceeds safety size limit (%d bytes)", limit)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func downloadAndExtractBinary(client *http.Client, asset releaseAsset, binDir, dest string, direct bool, binName, prefix string, copyDLLs bool) error {
	if err := validateDownloadURL(asset.URL); err != nil {
		return err
	}
	req, err := http.NewRequest("GET", asset.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "bastion-cli")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed with HTTP %d", resp.StatusCode)
	}

	// Stream download to temp file while computing SHA-256 and enforcing size cap.
	tmp, err := os.CreateTemp(binDir, ".bastion-dl-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxBinaryBytes+1)
	n, err := io.Copy(io.MultiWriter(tmp, hasher), limited)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	if n > maxBinaryBytes {
		_ = tmp.Close()
		return fmt.Errorf("downloaded artifact exceeds %d byte safety cap", maxBinaryBytes)
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if err := verifySHA256(actualHash, asset.SHA256); err != nil {
		return err
	}

	if direct {
		if err := os.Chmod(tmpPath, 0755); err != nil {
			return err
		}
		return os.Rename(tmpPath, dest)
	}

	if strings.HasSuffix(asset.URL, ".zip") {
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
				safeTarget, serr := safeJoin(binDir, base)
				if serr != nil {
					return serr
				}
				target = safeTarget
			}
			if target != "" {
				rc, err := f.Open()
				if err != nil {
					return err
				}
				wErr := atomicWriteFile(target, rc, 0755, maxBinaryBytes)
				_ = rc.Close()
				if wErr != nil {
					return wErr
				}
			}
		}
		if !found {
			return fmt.Errorf("%s not found in zip", binName)
		}
		return nil
	}

	if strings.HasSuffix(asset.URL, ".tar.gz") || strings.HasSuffix(asset.URL, ".tgz") {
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
				return atomicWriteFile(dest, tr, 0755, maxBinaryBytes)
			}
		}
		return fmt.Errorf("%s not found in tar.gz", binName)
	}
	return fmt.Errorf("unsupported archive: %s", asset.URL)
}

func downloadSemgrepRules(client *http.Client, rulesRoot string) error {
	rulesURL := "https://github.com/semgrep/semgrep-rules/archive/refs/heads/develop.tar.gz"
	if err := validateDownloadURL(rulesURL); err != nil {
		return err
	}
	req, err := http.NewRequest("GET", rulesURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "bastion-cli")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("semgrep-rules download failed with HTTP %d", resp.StatusCode)
	}

	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gz.Close()

	keep := map[string]bool{
		"c": true, "cpp": true, "rust": true, "go": true, "javascript": true, "typescript": true,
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
		// Strip top-level "semgrep-rules-develop/" prefix and enforce path-traversal guard
		parts := strings.SplitN(filepath.ToSlash(hdr.Name), "/", 3)
		if len(parts) < 3 || !keep[parts[1]] {
			continue
		}
		dest, err := safeJoin(rulesRoot, filepath.ToSlash(filepath.Join(parts[1], parts[2])))
		if err != nil {
			continue
		}
		if err := atomicWriteFile(dest, tr, 0644, maxRuleFileBytes); err != nil {
			return err
		}
	}
	return nil
}
