package vault

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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
	// For a cloud destination the key is refused before any request is sent.
	var requests int32
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
	}))
	defer store.Close()
	_, err := Save(context.Background(), Config{Kind: "s3", Bucket: "b", Region: "r", AccessKey: "a", SecretKey: "s", Endpoint: store.URL}, "../other/x", nil, "")
	if err == nil || !strings.Contains(err.Error(), "key") {
		t.Errorf("Save with a ../ key for a cloud destination: err = %v, want a key error", err)
	}
	if n := atomic.LoadInt32(&requests); n != 0 {
		t.Errorf("a refused key still sent %d request(s) to the cloud destination", n)
	}
}
