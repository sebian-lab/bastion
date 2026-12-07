package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDownloadURL(t *testing.T) {
	valid := []string{
		"https://api.github.com/repos/astral-sh/ruff/releases/latest",
		"https://github.com/semgrep/semgrep-rules/archive/refs/heads/develop.tar.gz",
		"https://objects.githubusercontent.com/github-production-release-asset-123/ruff.zip",
		"https://release-assets.githubusercontent.com/some-asset.tar.gz",
	}
	for _, u := range valid {
		if err := validateDownloadURL(u); err != nil {
			t.Errorf("expected valid URL %q, got error: %v", u, err)
		}
	}

	invalid := []string{
		"http://github.com/astral-sh/ruff/releases/download/v1/ruff.zip",
		"https://evil.example.com/ruff.zip",
		"https://github.com.evil.com/ruff.zip",
		"file:///etc/passwd",
		"ftp://github.com/ruff.zip",
	}
	for _, u := range invalid {
		if err := validateDownloadURL(u); err == nil {
			t.Errorf("expected error for untrusted/insecure URL %q", u)
		}
	}
}

func TestSafeJoinPreventsPathTraversal(t *testing.T) {
	base := t.TempDir()

	if _, err := safeJoin(base, "python/security/eval.yml"); err != nil {
		t.Errorf("expected safe nested path to succeed, got: %v", err)
	}

	bad := []string{
		"../escape.yml",
		"python/../../escape.yml",
		"../../etc/passwd",
	}
	for _, rel := range bad {
		if got, err := safeJoin(base, rel); err == nil {
			t.Errorf("expected traversal error for %q, got %q", rel, got)
		}
	}
}

func TestChecksumParsingAndVerification(t *testing.T) {
	payload := "bastion-test-binary"
	sum := sha256.Sum256([]byte(payload))
	goodHex := hex.EncodeToString(sum[:])

	checksums := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other.zip\n" +
		goodHex + "  *ruff-x86_64-pc-windows-msvc.zip\n"

	parsed := parseChecksumForAsset(strings.NewReader(checksums), "ruff-x86_64-pc-windows-msvc.zip")
	if parsed != goodHex {
		t.Fatalf("expected %s, got %q", goodHex, parsed)
	}
	if err := verifySHA256(goodHex, parsed); err != nil {
		t.Fatalf("expected valid SHA-256 verification, got: %v", err)
	}
	if err := verifySHA256(goodHex, strings.Repeat("0", 64)); err == nil {
		t.Fatalf("expected SHA-256 mismatch error")
	}
}

func TestAtomicWriteFileAndSizeCap(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "tool.bin")

	if err := atomicWriteFile(dest, strings.NewReader("hello"), 0755, 16); err != nil {
		t.Fatalf("atomicWriteFile failed: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != "hello" {
		t.Fatalf("unexpected file contents: %q (err=%v)", string(got), err)
	}

	if err := atomicWriteFile(dest, strings.NewReader("this-exceeds-the-cap"), 0755, 5); err == nil {
		t.Fatalf("expected size cap error")
	}
	// Original file must remain intact after failed atomic write
	got, _ = os.ReadFile(dest)
	if string(got) != "hello" {
		t.Fatalf("atomic write corrupted original file: %q", string(got))
	}
}
