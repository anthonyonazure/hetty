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
	if plaintextExposureWarning("127.0.0.1", "tok", false) != "" || plaintextExposureWarning("0.0.0.0", "", false) != "" {
		t.Error("plain-HTTP warning fired when nothing is exposed with a token")
	}
	if plaintextExposureWarning("0.0.0.0", "tok", false) == "" || plaintextExposureWarning("", "tok", false) == "" {
		t.Error("no plain-HTTP warning for a network-reachable listener with a token")
	}
	if msfInsecureWarning("https://127.0.0.1:55553/api/", true) != "" || msfInsecureWarning("https://10.0.0.5:55553/api/", false) != "" {
		t.Error("Metasploit warning fired for a loopback or verified endpoint")
	}
	if msfInsecureWarning("https://10.0.0.5:55553/api/", true) == "" {
		t.Error("no warning for unverified Metasploit credentials sent off this machine")
	}
}

// A trusted webhook that redirects must not get the alert re-sent elsewhere
// (for example downgraded to plain HTTP).
func TestAlertDoesNotFollowRedirects(t *testing.T) {
	var plain, hookHits int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&plain, 1)
	}))
	defer elsewhere.Close()
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hookHits, 1)
		http.Redirect(w, r, elsewhere.URL+"/hook", http.StatusTemporaryRedirect)
	}))
	defer hook.Close()

	saved := alertHTTPClient
	trusted := *hook.Client()
	trusted.CheckRedirect = alertHTTPClient.CheckRedirect
	trusted.Timeout = alertHTTPClient.Timeout
	alertHTTPClient = &trusted
	defer func() { alertHTTPClient = saved }()

	sendAlert(monitor.Schedule{Name: "s", Target: "example.com", AlertURL: hook.URL + "/hooks/SECRET"},
		monitor.Diff{Added: []string{"x"}})
	if n := atomic.LoadInt32(&hookHits); n != 1 {
		t.Fatalf("webhook received %d request(s), want 1, so the redirect was never exercised", n)
	}
	if n := atomic.LoadInt32(&plain); n != 0 {
		t.Fatal("alert followed a redirect to another address")
	}
}

func TestMetasploitPlainHTTPWarning(t *testing.T) {
	for _, insecure := range []bool{true, false} {
		if msfInsecureWarning("http://10.0.0.5:55553/api/", insecure) == "" {
			t.Errorf("no warning for plain-HTTP Metasploit credentials off this machine (insecure=%v)", insecure)
		}
	}
	if msfInsecureWarning("http://127.0.0.1:55553/api/", true) != "" {
		t.Error("warning for a loopback Metasploit endpoint")
	}
}

// Snapshot folder names stay short for long IDs and distinct for schedules
// whose IDs and names look alike once cleaned.
func TestMonitorSnapshotKeyBoundedAndDistinct(t *testing.T) {
	long := monitorSnapshotKey(monitor.Schedule{ID: strings.Repeat("x", 500), Name: strings.Repeat("n", 500)}, time.Unix(0, 0))
	for _, part := range strings.Split(long, "/") {
		if len(part) > 100 {
			t.Errorf("key part of %d characters: %q", len(part), part)
		}
	}
	a := monitorSnapshotKey(monitor.Schedule{ID: "a/b", Name: "x y"}, time.Unix(0, 0))
	b := monitorSnapshotKey(monitor.Schedule{ID: "a_b", Name: "x_y"}, time.Unix(0, 0))
	if a == b {
		t.Errorf("different schedules share the snapshot key %q", a)
	}
}

// Crawl & Scan actively attacks what it crawls, so it must stay on the target
// even when the caller (like the Scanner page) sends no scope.
func TestCrawlScanStaysOnTheTarget(t *testing.T) {
	srv, done := setupAPI(t)
	defer done()
	var offTarget int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&offTarget, 1)
		_, _ = w.Write([]byte("<html><body>someone else's site</body></html>"))
	}))
	defer other.Close()
	// Same machine, different host name, so it is a different site.
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	var inside int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/inside":
			atomic.AddInt32(&inside, 1)
			_, _ = w.Write([]byte("<html><body>inside</body></html>"))
		case "/away":
			http.Redirect(w, r, otherURL+"/redirected", http.StatusFound)
		default:
			_, _ = w.Write([]byte(`<html><body><a href="/inside?x=1">inside</a> <a href="/away">away</a> ` +
				`<a href="` + otherURL + `/page?q=1">partner</a></body></html>`))
		}
	}))
	defer target.Close()

	// The Scanner page sends only page and depth limits.
	status, out := doReq(t, srv.URL, "POST", "/api/scanner/crawl-scan", map[string]interface{}{
		"seed":    target.URL + "/",
		"options": map[string]interface{}{"maxDepth": 2, "maxPages": 10},
	})
	if status != 200 {
		t.Fatalf("crawl-scan status %d: %v", status, out)
	}
	if atomic.LoadInt32(&inside) == 0 {
		t.Fatal("the same-host page was never reached, so the test proves nothing")
	}
	if n := atomic.LoadInt32(&offTarget); n != 0 {
		t.Fatalf("Crawl & Scan sent %d request(s) to a site other than the target", n)
	}

	// Hosts the caller lists explicitly are crawled, even with no limits given
	// (this also shows the other site is reachable, so the check above is real).
	status, out = doReq(t, srv.URL, "POST", "/api/scanner/crawl-scan", map[string]interface{}{
		"seed":    target.URL + "/",
		"options": map[string]interface{}{"allowedHosts": []string{"127.0.0.1", "localhost"}},
	})
	if status != 200 {
		t.Fatalf("crawl-scan with allowed hosts: status %d: %v", status, out)
	}
	if atomic.LoadInt32(&offTarget) == 0 {
		t.Fatal("an explicitly allowed host was not crawled")
	}
}
