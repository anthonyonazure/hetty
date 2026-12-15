package main

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

// newGuardedRouter wires the admin subrouter exactly as Exec does, with stub
// handlers for an API route, a UI route, the OOB callback path and the proxy
// fallback.
func newGuardedRouter(t *testing.T, listenHost, authToken string, allowedOrigins ...string) http.Handler {
	t.Helper()
	guard, err := newAdminGuard(listenHost, allowedOrigins)
	if err != nil {
		t.Fatalf("newAdminGuard: %v", err)
	}
	router := mux.NewRouter().SkipClean(true)
	admin := newAdminSubrouter(router, listenHost, "8080", guard, authToken)
	ok := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Reached", name)
			w.WriteHeader(http.StatusOK)
		})
	}
	admin.PathPrefix("/api/").Handler(ok("api"))
	admin.PathPrefix("/oob/").Handler(ok("oob"))
	admin.PathPrefix("").Handler(ok("ui"))
	router.PathPrefix("").Handler(ok("proxy"))
	return router
}

type reqOpt func(*http.Request)

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }

// send serves a request whose Host header is host. A target starting with
// "http://" is sent in absolute form, as a browser does through a proxy.
func send(t *testing.T, h http.Handler, method, host, target string, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	raw := method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

var jsonBody = withHeader("Content-Type", "application/json")

func TestDefaultAddrIsLoopbackOnly(t *testing.T) {
	cmd, _ := NewHettyCommand()
	f := cmd.FlagSet.Lookup("addr")
	if f == nil {
		t.Fatal("no --addr flag")
	}
	if f.DefValue != "127.0.0.1:8080" {
		t.Fatalf("--addr default = %q, want 127.0.0.1:8080", f.DefValue)
	}
}

func TestGuardRefusesUnknownHost(t *testing.T) {
	h := newGuardedRouter(t, "127.0.0.1", "")
	hosts := []string{
		"attacker.example:8080",      // DNS rebinding
		"attacker.example",           //
		"localhost.attacker.example", // look-alike
		"127.0.0.1.attacker.example", // look-alike
		"hetty.proxy:8080",           // only valid through the proxy
	}
	// The machine name is not trusted by default (unless it is literally
	// localhost or an IP address, which are trusted anyway).
	if hn := normaliseHostname(hostOnly(machineHostname())); hn != "" && hn != "localhost" && net.ParseIP(hn) == nil {
		hosts = append(hosts, hn+":8080")
	}

	for _, host := range hosts {
		if rec := send(t, h, "GET", host, "/api/x"); rec.Code != http.StatusForbidden {
			t.Errorf("GET /api/x with Host %q: status %d, want 403", host, rec.Code)
		}
		if rec := send(t, h, "GET", host, "/"); rec.Code != http.StatusForbidden {
			t.Errorf("GET / with Host %q: status %d, want 403", host, rec.Code)
		}
	}
}

func TestGuardAcceptsKnownHosts(t *testing.T) {
	h := newGuardedRouter(t, "127.0.0.1", "", "http://hetty.lab.example:8080")
	for _, host := range []string{
		"localhost:8080", "localhost", "127.0.0.1:8080", "[::1]:8080", "10.1.2.3:8080",
		"hetty.lab.example:8080", "LOCALHOST:8080",
	} {
		if rec := send(t, h, "GET", host, "/api/x"); rec.Code != http.StatusOK {
			t.Errorf("Host %q: status %d, want 200", host, rec.Code)
		}
	}
	// hetty.proxy is fine when the request really came through the proxy.
	if rec := send(t, h, "GET", "hetty.proxy", "http://hetty.proxy/api/x"); rec.Code != http.StatusOK {
		t.Errorf("proxied hetty.proxy: status %d, want 200", rec.Code)
	}
}

func TestGuardListenHostIsKnown(t *testing.T) {
	h := newGuardedRouter(t, "hetty-box.internal", "")
	if rec := send(t, h, "GET", "hetty-box.internal:8080", "/"); rec.Code != http.StatusOK {
		t.Fatalf("listen host: status %d, want 200", rec.Code)
	}
}

func TestGuardRefusesForeignOrigin(t *testing.T) {
	h := newGuardedRouter(t, "127.0.0.1", "")
	for _, origin := range []string{
		"https://attacker.example",
		"http://127.0.0.1:18081", // another local site
		"http://localhost:3000",  // same host, other port
		"null",                   // sandboxed frame or data: URL
		"not a url",
	} {
		rec := send(t, h, "POST", "localhost:8080", "/api/x", jsonBody, withHeader("Origin", origin))
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST with Origin %q: status %d, want 403", origin, rec.Code)
		}
		rec = send(t, h, "GET", "localhost:8080", "/api/x", withHeader("Origin", origin))
		if rec.Code != http.StatusForbidden {
			t.Errorf("GET with Origin %q: status %d, want 403", origin, rec.Code)
		}
	}
}

func TestGuardAcceptsSameOriginAndListedOrigins(t *testing.T) {
	h := newGuardedRouter(t, "127.0.0.1", "", "http://localhost:3000")
	cases := []struct{ host, target, origin string }{
		{"localhost:8080", "/api/x", "http://localhost:8080"},
		{"127.0.0.1:8080", "/api/x", "http://127.0.0.1:8080"},
		{"[::1]:8080", "/api/x", "http://[::1]:8080"},
		{"localhost:8080", "/api/x", "http://localhost:3000"}, // --allowed-origins
		{"hetty.proxy", "http://hetty.proxy/api/x", "http://hetty.proxy"},
		{"localhost:8080", "/api/x", ""}, // non-browser client
	}
	for _, c := range cases {
		opts := []reqOpt{jsonBody}
		if c.origin != "" {
			opts = append(opts, withHeader("Origin", c.origin))
		}
		if rec := send(t, h, "POST", c.host, c.target, opts...); rec.Code != http.StatusOK {
			t.Errorf("Host %q Origin %q: status %d, want 200", c.host, c.origin, rec.Code)
		}
	}
}

func TestGuardRequiresJSONForAPIWrites(t *testing.T) {
	h := newGuardedRouter(t, "127.0.0.1", "")
	for _, ct := range []string{
		"", "text/plain", "text/plain;charset=UTF-8", "application/x-www-form-urlencoded",
		"multipart/form-data; boundary=x", "application/jsonx",
	} {
		for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			opts := []reqOpt{}
			if ct != "" {
				opts = append(opts, withHeader("Content-Type", ct))
			}
			if rec := send(t, h, m, "localhost:8080", "/api/x", opts...); rec.Code != http.StatusUnsupportedMediaType {
				t.Errorf("%s with Content-Type %q: status %d, want 415", m, ct, rec.Code)
			}
		}
	}
	for _, ct := range []string{"application/json", "application/json; charset=utf-8", "Application/JSON"} {
		if rec := send(t, h, "POST", "localhost:8080", "/api/x", withHeader("Content-Type", ct)); rec.Code != http.StatusOK {
			t.Errorf("POST with Content-Type %q: status %d, want 200", ct, rec.Code)
		}
	}
	if rec := send(t, h, "GET", "localhost:8080", "/api/x"); rec.Code != http.StatusOK {
		t.Errorf("GET without Content-Type: status %d, want 200", rec.Code)
	}
}

// A browser that has stored HTTP Basic credentials for Hetty may attach them
// to a form another site submits. The guard must refuse that request even
// though the credentials are valid.
func TestGuardRefusesCrossSiteFormEvenWithValidCredentials(t *testing.T) {
	h := newGuardedRouter(t, "127.0.0.1", "s3cret")
	rec := send(t, h, "POST", "localhost:8080", "/api/x",
		withHeader("Content-Type", "text/plain"),
		withHeader("Origin", "http://127.0.0.1:18081"),
		func(r *http.Request) { r.SetBasicAuth("x", "s3cret") })
	if rec.Code == http.StatusOK || rec.Header().Get("X-Reached") != "" {
		t.Fatalf("cross-site form with cached credentials reached the API (status %d)", rec.Code)
	}
	// The same credentials from Hetty's own page still work.
	rec = send(t, h, "POST", "localhost:8080", "/api/x", jsonBody,
		withHeader("Origin", "http://localhost:8080"),
		func(r *http.Request) { r.SetBasicAuth("x", "s3cret") })
	if rec.Code != http.StatusOK {
		t.Fatalf("same-origin request with credentials: status %d, want 200", rec.Code)
	}
}

func TestGuardLeavesOOBAndProxyTrafficAlone(t *testing.T) {
	h := newGuardedRouter(t, "127.0.0.1", "")
	// Collaborator callbacks come from target servers with any Host and body.
	rec := send(t, h, "POST", "203.0.113.9.nip.example", "/oob/abc",
		withHeader("Content-Type", "text/plain"), withHeader("Origin", "https://target.example"))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Reached") != "oob" {
		t.Errorf("OOB callback: status %d reached %q, want 200 oob", rec.Code, rec.Header().Get("X-Reached"))
	}
	// Proxied requests go to the proxy, whatever their Host or Origin.
	rec = send(t, h, "POST", "shop.example", "http://shop.example/cart",
		withHeader("Content-Type", "application/x-www-form-urlencoded"), withHeader("Origin", "http://shop.example"))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Reached") != "proxy" {
		t.Errorf("proxied request: status %d reached %q, want 200 proxy", rec.Code, rec.Header().Get("X-Reached"))
	}
}

func TestAllowedOriginsValidation(t *testing.T) {
	for _, bad := range []string{"ftp://x.example", "http://x.example/path", "x.example:8080", "http://user@x.example"} {
		if _, err := newAdminGuard("127.0.0.1", []string{bad}); err == nil {
			t.Errorf("newAdminGuard accepted --allowed-origins %q", bad)
		}
	}
	if _, err := newAdminGuard("127.0.0.1", splitList(" http://a.example:8080 , https://b.example ")); err != nil {
		t.Errorf("valid list refused: %v", err)
	}
}

func machineHostname() string {
	hn, _ := os.Hostname()
	return hn
}

func TestGuardForbidsFramingByOtherSites(t *testing.T) {
	h := newGuardedRouter(t, "127.0.0.1", "")
	rec := send(t, h, "GET", "localhost:8080", "/")
	if got := rec.Header().Get("X-Frame-Options"); got != "SAMEORIGIN" {
		t.Errorf("X-Frame-Options = %q, want SAMEORIGIN", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != "frame-ancestors 'self'" {
		t.Errorf("Content-Security-Policy = %q, want frame-ancestors 'self'", got)
	}
}

func TestAuthTokenDoesNotBlockCollaboratorCallbacks(t *testing.T) {
	h := newGuardedRouter(t, "127.0.0.1", "s3cret")
	if rec := send(t, h, "GET", "203.0.113.9", "/oob/abc"); rec.Code != http.StatusOK {
		t.Errorf("OOB callback without token: status %d, want 200", rec.Code)
	}
	if rec := send(t, h, "GET", "localhost:8080", "/api/x"); rec.Code != http.StatusUnauthorized {
		t.Errorf("API without token: status %d, want 401", rec.Code)
	}
	if rec := send(t, h, "GET", "localhost:8080", "/"); rec.Code != http.StatusUnauthorized {
		t.Errorf("UI without token: status %d, want 401", rec.Code)
	}
}

func TestProxiedRequestsToThisMachineGoToTheProxy(t *testing.T) {
	h := newGuardedRouter(t, "127.0.0.1", "")
	hn := machineHostname()
	if hn == "" {
		t.Skip("no hostname")
	}
	rec := send(t, h, "GET", hn+":3000", "http://"+hn+":3000/")
	if rec.Header().Get("X-Reached") != "proxy" {
		t.Errorf("proxied request to %s:3000 reached %q (status %d), want proxy", hn, rec.Header().Get("X-Reached"), rec.Code)
	}
}

func TestExposureNeedsToken(t *testing.T) {
	for _, h := range []string{"127.0.0.1", "localhost", "::1", "[::1]", "127.0.0.2"} {
		if err := checkExposure(h, "", false); err != nil {
			t.Errorf("loopback %q refused: %v", h, err)
		}
	}
	for _, h := range []string{"", "0.0.0.0", "::", "192.168.1.5", "hetty.lab.example"} {
		if err := checkExposure(h, "", false); err == nil {
			t.Errorf("non-loopback %q allowed without a token", h)
		}
		if err := checkExposure(h, "s3cret", false); err != nil {
			t.Errorf("non-loopback %q with a token refused: %v", h, err)
		}
		if err := checkExposure(h, "", true); err != nil {
			t.Errorf("non-loopback %q with --insecure-no-auth refused: %v", h, err)
		}
	}
	cmd, _ := NewHettyCommand()
	if f := cmd.FlagSet.Lookup("insecure-no-auth"); f == nil || f.DefValue != "false" {
		t.Fatalf("--insecure-no-auth flag missing or not off by default")
	}
}
