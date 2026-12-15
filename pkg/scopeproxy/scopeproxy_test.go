package scopeproxy

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func counting(t *testing.T, tlsServer bool) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("reached"))
	})
	var srv *httptest.Server
	if tlsServer {
		srv = httptest.NewTLSServer(h)
	} else {
		srv = httptest.NewServer(h)
	}
	t.Cleanup(srv.Close)
	return srv, &hits
}

func clientVia(t *testing.T, p *Proxy) *http.Client {
	t.Helper()
	u, _ := url.Parse(p.URL())
	return &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(u),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test server certificate
	}}
}

// get fetches rawURL through the proxy and returns the status, or 0 when the
// proxy refused a CONNECT (the client reports that as an error).
func get(t *testing.T, c *http.Client, rawURL string) int {
	t.Helper()
	res, err := c.Get(rawURL)
	if err != nil {
		if strings.Contains(err.Error(), "Forbidden") {
			return http.StatusForbidden
		}
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res.StatusCode
}

// asLocalhost names a test server by "localhost", a different host from its
// "127.0.0.1" that resolves to a loopback address.
func asLocalhost(u string) string { return strings.Replace(u, "127.0.0.1", "localhost", 1) }

// Hosts in scope are reached over plain HTTP and through a CONNECT tunnel; a
// host outside scope that resolves to a loopback address is refused for
// both, and nothing reaches it.
func TestOffScopeLocalAddressesAreRefused(t *testing.T) {
	plain, plainHits := counting(t, false)
	secure, secureHits := counting(t, true)

	p, err := Start(NewScope("127.0.0.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c := clientVia(t, p)

	if s := get(t, c, plain.URL+"/"); s != http.StatusOK {
		t.Fatalf("in-scope plain request: status %d", s)
	}
	if s := get(t, c, secure.URL+"/"); s != http.StatusOK {
		t.Fatalf("in-scope tunnelled request: status %d", s)
	}
	if atomic.LoadInt32(plainHits) != 1 || atomic.LoadInt32(secureHits) != 1 {
		t.Fatal("in-scope requests did not arrive")
	}

	for _, target := range []string{asLocalhost(plain.URL) + "/", asLocalhost(secure.URL) + "/"} {
		if s := get(t, c, target); s != http.StatusForbidden {
			t.Errorf("off-scope %s: status %d, want 403", target, s)
		}
	}
	if atomic.LoadInt32(plainHits) != 1 || atomic.LoadInt32(secureHits) != 1 {
		t.Fatal("a refused request still reached the server")
	}
	if len(p.Refused()) != 2 {
		t.Errorf("refused hosts = %v, want both", p.Refused())
	}
}

// An IP address is a different host from a name, so scoping a name does not
// open its address, and the refusal comes from the address policy: one that
// accepts loopback lets the same request through.
func TestRefusalIsTheAddressPolicy(t *testing.T) {
	srv, hits := counting(t, false)

	strict, _ := Start(NewScope("localhost"), nil)
	defer strict.Close()
	if s := get(t, clientVia(t, strict), srv.URL+"/"); s != http.StatusForbidden {
		t.Fatalf("an off-scope loopback IP was not refused: status %d", s)
	}

	lenient, _ := Start(NewScope("localhost"), func(net.IP) bool { return true })
	defer lenient.Close()
	if s := get(t, clientVia(t, lenient), srv.URL+"/"); s != http.StatusOK {
		t.Fatalf("with every address allowed, status %d", s)
	}
	if n := atomic.LoadInt32(hits); n != 1 {
		t.Fatalf("server saw %d requests, want 1 (only the lenient one)", n)
	}
}

func TestIsPublicAddr(t *testing.T) {
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "151.101.1.69"} {
		if !IsPublicAddr(net.ParseIP(s)) {
			t.Errorf("%s should be public", s)
		}
	}
	for _, s := range []string{
		"127.0.0.1", "127.9.9.9", "::1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"fe80::1", "fc00::1", "fd12::1", "100.64.0.1", "0.0.0.0", "::", "::ffff:10.0.0.1",
		"::ffff:127.0.0.1", "224.0.0.1", "255.255.255.255", "64:ff9b::a00:1", "198.18.0.1",
		"fec0::1", "feff::1", "::a00:1",
	} {
		if IsPublicAddr(net.ParseIP(s)) {
			t.Errorf("%s should not be public", s)
		}
	}
}

func TestScopeMatchesHostSpellings(t *testing.T) {
	s := NewScope("https://App.Example.:8443/x", "10.0.0.1", "[::1]:80")
	for _, h := range []string{"app.example", "APP.example.", "http://app.example:1/", "app.example:443", "10.0.0.1", "::0001", "[::1]"} {
		if !s.Contains(h) {
			t.Errorf("%q should be in scope", h)
		}
	}
	for _, h := range []string{"example", "evil.app.example", "app.example.evil", "10.0.0.2", ""} {
		if s.Contains(h) {
			t.Errorf("%q should not be in scope", h)
		}
	}
}

// Closing the proxy ends open tunnels too, so nothing outlives a crawl.
func TestCloseEndsOpenTunnels(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		if c, err := upstream.Accept(); err == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c) // hold the tunnel open
		}
	}()

	p, _ := Start(NewScope("127.0.0.1"), nil)
	conn, err := net.Dial("tcp", strings.TrimPrefix(p.URL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("CONNECT " + upstream.Addr().String() + " HTTP/1.1\r\nHost: " + upstream.Addr().String() + "\r\n\r\n"))
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	status := make([]byte, 12)
	if _, err := io.ReadFull(conn, status); err != nil || !strings.Contains(string(status), "200") {
		t.Fatalf("tunnel not opened: %q, %v", status, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, 27)) // rest of the status reply

	_ = p.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("the tunnel stayed open after Close (read: %v)", err)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
