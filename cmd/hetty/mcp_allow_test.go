package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// No test may query the public certificate log, even when a check it relies on
// is broken: recon_subdomains goes to a closed local port instead.
func init() { mcpCTLogURL = "http://127.0.0.1:9" }

// offlineTools are the only tools allowed to omit a target argument.
var offlineTools = map[string]bool{"decode": true}

func countingServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func mustAllow(t *testing.T, spec string) *targetAllowList {
	t.Helper()
	a, err := parseTargetAllowList(spec)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// targetFor returns an argument value pointing a tool at the test server.
func targetFor(arg string, srv *httptest.Server) string {
	if arg == "domain" {
		return strings.TrimPrefix(strings.Split(srv.URL, ":")[1], "//")
	}
	return srv.URL + "/"
}

func callJSON(t *testing.T, srv interface {
	CallTool(context.Context, string, json.RawMessage) (string, bool)
}, tool string, args map[string]interface{}) (string, bool) {
	t.Helper()
	b, _ := json.Marshal(args)
	return srv.CallTool(context.Background(), tool, b)
}

// Every tool that can reach the network refuses a target outside the list,
// whether the list is empty or names other hosts, and sends nothing. Looping
// over the registered tools means a new tool cannot skip the check.
func TestMCPToolsRefuseTargetsOutsideTheList(t *testing.T) {
	target, hits := countingServer(t)
	// A certificate log lookup is counted as a hit too.
	saved := mcpCTLogURL
	mcpCTLogURL = target.URL
	defer func() { mcpCTLogURL = saved }()
	for _, spec := range []string{"", "allowed.example", "*.allowed.example,10.9.8.0/24"} {
		srv := buildMCPServer(mustAllow(t, spec))
		for _, tool := range srv.Tools() {
			if tool.TargetArg == "" {
				if !offlineTools[tool.Name] {
					t.Errorf("tool %q has no TargetArg, so its target is never checked", tool.Name)
				}
				continue
			}
			text, isErr := callJSON(t, srv, tool.Name, map[string]interface{}{tool.TargetArg: targetFor(tool.TargetArg, target)})
			if !isErr || !strings.HasPrefix(text, "refused: ") {
				t.Errorf("list %q: %s was not refused: %s", spec, tool.Name, text)
			}
		}
	}
	if n := atomic.LoadInt32(hits); n != 0 {
		t.Fatalf("refused tools still sent %d request(s)", n)
	}
}

// An allowed target is reached (so the refusals above are the check, not a
// broken setup), and offline tools keep working.
func TestMCPToolsReachAllowedTargets(t *testing.T) {
	target, hits := countingServer(t)
	srv := buildMCPServer(mustAllow(t, "127.0.0.1"))
	if text, isErr := callJSON(t, srv, "fingerprint", map[string]interface{}{"url": target.URL + "/"}); isErr {
		t.Fatalf("fingerprint of an allowed target failed: %s", text)
	}
	if atomic.LoadInt32(hits) == 0 {
		t.Fatal("the allowed target was never contacted")
	}
	if text, isErr := callJSON(t, srv, "decode", map[string]interface{}{"input": "aGk="}); isErr {
		t.Fatalf("decode failed: %s", text)
	}
}

// No tool follows a redirect off the list. Every network tool is pointed at an
// allowed server that redirects everything to a host off the list, and must
// be seen to reach it, so a tool that fails before sending anything does not
// pass by default. Looping over the registered tools covers tools added later.
// recon_subdomains takes a bare domain; its certificate log lookup goes to the
// same redirecting server.
func TestMCPRedirectsStayOnTheList(t *testing.T) {
	elsewhere, hits := countingServer(t)
	offList := strings.Replace(elsewhere.URL, "127.0.0.1", "localhost", 1)
	var bounced int32
	bouncer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&bounced, 1)
		http.Redirect(w, r, offList+"/landing", http.StatusTemporaryRedirect)
	}))
	defer bouncer.Close()
	saved := mcpCTLogURL
	mcpCTLogURL = bouncer.URL
	defer func() { mcpCTLogURL = saved }()

	srv := buildMCPServer(mustAllow(t, "127.0.0.1"))
	tested := 0
	for _, tool := range srv.Tools() {
		if tool.TargetArg == "" {
			continue
		}
		target := bouncer.URL + "/"
		if tool.TargetArg == "domain" {
			target = "127.0.0.1"
		}
		before := atomic.LoadInt32(&bounced)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		b, _ := json.Marshal(map[string]interface{}{tool.TargetArg: target})
		text, _ := srv.CallTool(ctx, tool.Name, b)
		cancel()
		if atomic.LoadInt32(&bounced) == before {
			t.Errorf("%s never reached the allowed server, so its redirects were not tested: %.200s", tool.Name, text)
		}
		tested++
	}
	if tested < 8 {
		t.Fatalf("only %d network tools were tested", tested)
	}
	if n := atomic.LoadInt32(hits); n != 0 {
		t.Fatalf("a redirect took %d request(s) to a host off the list", n)
	}
}

// The checked value must be the value the tool uses: Go's JSON decoding
// matches argument names case-insensitively.
func TestMCPTargetArgumentSpellings(t *testing.T) {
	target, hits := countingServer(t)
	srv := buildMCPServer(mustAllow(t, "allowed.example"))
	cases := []map[string]interface{}{
		{"url": "http://allowed.example/", "URL": target.URL + "/"},
		{"URL": target.URL + "/"},
		{"url": 42},
	}
	for _, args := range cases {
		if _, isErr := callJSON(t, srv, "fingerprint", args); !isErr {
			t.Errorf("arguments %v were accepted", args)
		}
	}
	if _, isErr := callJSON(t, srv, "discover_content", map[string]interface{}{"seed": "http://allowed.example/", "ſeed": target.URL + "/"}); !isErr {
		t.Error("a Unicode look-alike of the target argument was accepted")
	}
	if n := atomic.LoadInt32(hits); n != 0 {
		t.Fatalf("argument tricks sent %d request(s) to a host off the list", n)
	}
}

func TestTargetAllowListMatching(t *testing.T) {
	a := mustAllow(t, "Example.COM., *.corp.example, 10.0.0.0/24, 2001:db8::1, https://app.example:8443")
	allowed := []string{
		"https://example.com/x", "http://EXAMPLE.com.:8080/", "https://a.corp.example/", "https://a.b.corp.example/",
		"http://10.0.0.7/", "http://[2001:db8:0::1]/", "https://app.example/", "example.com", "corp.example",
	}
	for _, target := range allowed {
		if err := a.Check(target); err != nil {
			t.Errorf("Check(%q): %v", target, err)
		}
	}
	refused := []string{
		"https://evil.example/", "https://example.com.evil.example/", "https://corp.example/", "http://10.0.1.7/",
		"https://user@evil.example/", "file:///etc/passwd", "gopher://example.com/", "", "example.com/path",
		"https://localhost/", "http://127.0.0.1/", "http://example.com@evil.example/",
	}
	for _, target := range refused {
		if err := a.Check(target); err == nil {
			t.Errorf("Check(%q) allowed it", target)
		}
	}
	for _, bad := range []string{"*", "*.", "*.*.example", "a/b", "http://"} {
		if _, err := parseTargetAllowList(bad); err == nil {
			t.Errorf("parseTargetAllowList(%q) accepted it", bad)
		}
	}
}
