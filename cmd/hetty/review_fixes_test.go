package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dstotijn/hetty/pkg/monitor"
	"github.com/dstotijn/hetty/pkg/vault"
)

// Monitoring alerts can carry secrets in the webhook URL, so they must only go
// to a server with a trusted certificate.
func TestAlertWebhookVerifiesTLS(t *testing.T) {
	var received int32
	impostor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&received, 1)
	}))
	defer impostor.Close()

	sendAlert(monitor.Schedule{Name: "s", Target: "example.com", AlertURL: impostor.URL + "/hooks/SECRET"},
		monitor.Diff{Added: []string{"new.example.com"}})
	if n := atomic.LoadInt32(&received); n != 0 {
		t.Fatal("alert was delivered to a server with an untrusted certificate")
	}

	// With the server's certificate trusted, the alert is delivered.
	saved := alertHTTPClient
	alertHTTPClient = impostor.Client()
	defer func() { alertHTTPClient = saved }()
	sendAlert(monitor.Schedule{Name: "s", Target: "example.com", AlertURL: impostor.URL + "/hooks/SECRET"},
		monitor.Diff{Added: []string{"new.example.com"}})
	if n := atomic.LoadInt32(&received); n != 1 {
		t.Fatalf("alert to a trusted server delivered %d time(s), want 1", n)
	}
}

// Monitor snapshot names come from the schedule name, which can be derived
// from the target URL; they must never form a path that leaves the folder.
func TestMonitorSnapshotKeyIsSafe(t *testing.T) {
	for _, name := range []string{"../../../.zshrc", "tool:nmap https://example.com/../../x", "a/b\\c", ".."} {
		key := monitorSnapshotKey(monitor.Schedule{ID: "sched-1", Name: name}, time.Unix(0, 0))
		if err := vault.CheckKey(key); err != nil {
			t.Errorf("name %q gave unsafe key %q: %v", name, key, err)
		}
		if strings.Count(key, "/") != 3 {
			t.Errorf("name %q changed the folder structure: %q", name, key)
		}
	}
}

func TestExposureWarnings(t *testing.T) {
	if plaintextExposureWarning("127.0.0.1", "tok") != "" || plaintextExposureWarning("0.0.0.0", "") != "" {
		t.Error("plain-HTTP warning fired when nothing is exposed with a token")
	}
	if plaintextExposureWarning("0.0.0.0", "tok") == "" || plaintextExposureWarning("", "tok") == "" {
		t.Error("no plain-HTTP warning for a network-reachable listener with a token")
	}
	if msfInsecureWarning("https://127.0.0.1:55553/api/", true) != "" || msfInsecureWarning("https://10.0.0.5:55553/api/", false) != "" {
		t.Error("Metasploit warning fired for a loopback or verified endpoint")
	}
	if msfInsecureWarning("https://10.0.0.5:55553/api/", true) == "" {
		t.Error("no warning for unverified Metasploit credentials sent off this machine")
	}
}
