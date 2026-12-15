package vault

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Saves to a local destination must stay inside its folder.
func TestLocalSavesStayInsideTheFolder(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "dest")
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Kind: "local", Dir: dir}

	_, _ = Save(context.Background(), cfg, "../outside/escaped.txt", []byte("x"), "text/plain")
	if _, err := os.Stat(filepath.Join(outside, "escaped.txt")); err == nil {
		t.Error("a ../ key wrote outside the destination folder")
	}

	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, _ = Save(context.Background(), cfg, "link/via-symlink.txt", []byte("x"), "text/plain")
	if _, err := os.Stat(filepath.Join(outside, "via-symlink.txt")); err == nil {
		t.Error("a symlinked folder inside the destination redirected the write outside it")
	}

	// A file name that is itself a symlink pointing outside.
	target := filepath.Join(outside, "target.txt")
	if err := os.WriteFile(target, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "report.txt")); err != nil {
		t.Fatal(err)
	}
	_, _ = Save(context.Background(), cfg, "report.txt", []byte("overwritten"), "text/plain")
	if b, _ := os.ReadFile(target); string(b) != "original" {
		t.Error("a symlinked file inside the destination let the save overwrite a file outside it")
	}
}

// Keys are checked for every destination kind, not only local folders.
func TestCheckKey(t *testing.T) {
	for _, bad := range []string{"", "/etc/x", "../x", "a/../../b", "a\\b", "a\x00b"} {
		if CheckKey(bad) == nil {
			t.Errorf("CheckKey(%q) accepted it", bad)
		}
	}
	for _, good := range []string{"report.html", "hetty/monitor/sched-1-name/20260101T000000Z.json", "a..b/c"} {
		if err := CheckKey(good); err != nil {
			t.Errorf("CheckKey(%q): %v", good, err)
		}
	}
	if _, err := Save(context.Background(), Config{Kind: "s3", Bucket: "b", Region: "r", AccessKey: "a", SecretKey: "s", Endpoint: "http://127.0.0.1:1"}, "../other/x", nil, ""); err == nil {
		t.Error("Save accepted a ../ key for a cloud destination")
	}
}
