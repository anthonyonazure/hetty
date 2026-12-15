package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"

	"github.com/dstotijn/hetty/pkg/proxy"
)

// tlsTestServer runs the admin router as Exec does with --tls: one port, plain
// HTTP and HTTPS, certificates from a throwaway CA.
type tlsTestServer struct {
	addr string // 127.0.0.1:port
	port string
	ca   *x509.CertPool
	ln   *sniffListener
}

func newTLSTestServer(t *testing.T, requireTLS bool, authToken string) *tlsTestServer {
	t.Helper()
	caCert, caKey, err := proxy.NewCA("Hetty test CA", "Hetty", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := proxy.NewCertConfig(caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := newAdminGuard("127.0.0.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	guard.requireTLS = requireTLS

	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(raw.Addr().String())
	router := mux.NewRouter().SkipClean(true)
	admin := newAdminSubrouter(router, "127.0.0.1", port, guard, authToken)
	ok := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Reached", name)
			if r.TLS != nil {
				w.Header().Set("X-TLS", "yes")
			}
		})
	}
	admin.PathPrefix("/api/").Handler(ok("api"))
	admin.PathPrefix("/oob/").Handler(ok("oob"))
	admin.PathPrefix("").Handler(ok("ui"))
	router.PathPrefix("").Handler(ok("proxy"))

	ln := newSniffListener(raw, adminTLSConfig(certs, guard))
	srv := &http.Server{Handler: router, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return &tlsTestServer{addr: raw.Addr().String(), port: port, ca: pool, ln: ln}
}

// get fetches rawURL, trusting the server's CA (and, for an http proxy URL,
// going through it).
func (s *tlsTestServer) get(t *testing.T, rawURL string, viaProxy bool, header ...string) (*http.Response, error) {
	t.Helper()
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: s.ca}}
	if viaProxy {
		p, _ := url.Parse("http://" + s.addr)
		tr.Proxy = http.ProxyURL(p)
	}
	req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}
	return res, err
}

// One port serves the admin interface over both plain HTTP and HTTPS, with a
// certificate the CA vouches for under localhost and under the IP address,
// and the proxy keeps working on that port.
func TestTLSAndPlainHTTPShareThePort(t *testing.T) {
	s := newTLSTestServer(t, false, "")
	checks := []struct {
		url, reached string
		tls, proxy   bool
	}{
		{"http://127.0.0.1:" + s.port + "/api/x", "api", false, false},
		{"https://localhost:" + s.port + "/api/x", "api", true, false},
		{"https://127.0.0.1:" + s.port + "/", "ui", true, false},
		{"http://198.51.100.7/somewhere", "proxy", false, true},
	}
	for _, c := range checks {
		res, err := s.get(t, c.url, c.proxy)
		if err != nil {
			t.Fatalf("%s: %v", c.url, err)
		}
		if res.Header.Get("X-Reached") != c.reached || (res.Header.Get("X-TLS") == "yes") != c.tls {
			t.Errorf("%s: reached %q (tls %q), want %q (tls %v)", c.url, res.Header.Get("X-Reached"), res.Header.Get("X-TLS"), c.reached, c.tls)
		}
	}
}

// The admin interface makes certificates only for names it answers to.
func TestTLSRefusesNamesItDoesNotAnswerTo(t *testing.T) {
	s := newTLSTestServer(t, false, "")
	conn, err := tls.Dial("tcp", s.addr, &tls.Config{ServerName: "bank.example", RootCAs: s.ca})
	if err == nil {
		conn.Close()
		t.Fatal("a certificate was issued for a name Hetty does not answer to")
	}
}

// The usual guard rules hold over HTTPS: same origin accepted, a foreign
// origin or unknown host refused, API writes must be JSON.
func TestGuardRulesHoldOverTLS(t *testing.T) {
	s := newTLSTestServer(t, false, "")
	base := "https://localhost:" + s.port
	if res, err := s.get(t, base+"/api/x", false, "Origin", base); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("same-origin request over HTTPS: %v %v", res, err)
	}
	if res, err := s.get(t, base+"/api/x", false, "Origin", "https://evil.example"); err != nil || res.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign origin over HTTPS: %v %v", res, err)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: s.ca, ServerName: "localhost"}}
	req, _ := http.NewRequest(http.MethodPost, base+"/api/x", strings.NewReader("a=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil || res.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("form-style API write over HTTPS: %v %v", res, err)
	}
	res.Body.Close()
	req, _ = http.NewRequest(http.MethodGet, base+"/api/x", nil)
	req.Host = "rebound.example:" + s.port
	res, err = (&http.Client{Transport: tr}).Do(req)
	if err != nil || res.StatusCode != http.StatusForbidden {
		t.Fatalf("unknown Host over HTTPS: %v %v", res, err)
	}
	res.Body.Close()
}

// With --tls, plain-HTTP admin requests from other machines are refused before
// the token is looked at; HTTPS, this machine, collaborator callbacks and the
// proxy are unaffected.
func TestTLSRequiredFromOtherMachines(t *testing.T) {
	guard, _ := newAdminGuard("0.0.0.0", nil)
	guard.requireTLS = true
	router := mux.NewRouter().SkipClean(true)
	admin := newAdminSubrouter(router, "0.0.0.0", "8080", guard, "s3cret")
	reached := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("X-Reached", "yes") })
	admin.PathPrefix("").Handler(reached)
	router.PathPrefix("").Handler(reached)

	try := func(remote, target string, tlsOn bool, token string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		req.RequestURI = target
		req.Host = "10.1.2.3:8080"
		req.RemoteAddr = remote
		if tlsOn {
			req.TLS = &tls.ConnectionState{}
		}
		if token != "" {
			req.Header.Set("X-Hetty-Token", token)
		}
		w := &recorder{header: http.Header{}}
		router.ServeHTTP(w, req)
		return &http.Response{StatusCode: w.status(), Header: w.header}
	}
	if res := try("192.0.2.7:4444", "/api/projects", false, "s3cret"); res.StatusCode != http.StatusForbidden || res.Header.Get("X-Reached") != "" {
		t.Errorf("plain admin request from another machine with the right token: %d, want 403", res.StatusCode)
	}
	if res := try("192.0.2.7:4444", "/api/projects", true, "s3cret"); res.StatusCode != http.StatusOK {
		t.Errorf("HTTPS admin request from another machine: %d, want 200", res.StatusCode)
	}
	if res := try("127.0.0.1:5555", "/api/projects", false, "s3cret"); res.StatusCode != http.StatusOK {
		t.Errorf("plain admin request from this machine: %d, want 200", res.StatusCode)
	}
	if res := try("192.0.2.7:4444", "/oob/abc", false, ""); res.StatusCode != http.StatusOK {
		t.Errorf("plain collaborator callback from another machine: %d, want 200", res.StatusCode)
	}
	if res := try("192.0.2.7:4444", "http://198.51.100.7/page", false, ""); res.StatusCode != http.StatusOK {
		t.Errorf("plain proxy request from another machine: %d, want 200", res.StatusCode)
	}
}

// A connection that sends nothing does not hold up the ones behind it, and
// closing the listener ends it.
func TestSilentConnectionsDoNotBlockOthers(t *testing.T) {
	s := newTLSTestServer(t, false, "")
	silent, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	start := time.Now()
	if _, err := s.get(t, "http://127.0.0.1:"+s.port+"/api/x", false); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("a request behind a silent connection took %v", took)
	}
	_ = s.ln.Close()
	_ = silent.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := silent.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("the silent connection stayed open after Close (read: %v)", err)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// HTTPS is opt-in: by default nothing changes.
func TestTLSIsOffByDefault(t *testing.T) {
	cmd, _ := NewHettyCommand()
	if f := cmd.FlagSet.Lookup("tls"); f == nil || f.DefValue != "false" {
		t.Fatalf("--tls default: %v, want false", f)
	}
	if plaintextExposureWarning("0.0.0.0", "tok", true) != "" {
		t.Error("the plain-HTTP warning is shown although --tls is on")
	}
}

// recorder is a minimal ResponseWriter.
type recorder struct {
	header http.Header
	code   int
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *recorder) WriteHeader(code int)        { r.code = code }
func (r *recorder) status() int {
	if r.code == 0 {
		return http.StatusOK
	}
	return r.code
}

// fakeConn reports a local address for GetCertificate.
type fakeConn struct {
	net.Conn
	local net.Addr
}

func (c fakeConn) LocalAddr() net.Addr { return c.local }

// An IP address offered as the name is not used: the certificate is for the
// address the connection arrived on, so clients cannot make Hetty mint (and
// keep) a certificate per address they invent.
func TestTLSIgnoresIPAddressesOfferedAsNames(t *testing.T) {
	caCert, caKey, _ := proxy.NewCA("Hetty test CA", "Hetty", time.Hour)
	certs, _ := proxy.NewCertConfig(caCert, caKey)
	guard, _ := newAdminGuard("127.0.0.1", nil)
	cfg := adminTLSConfig(certs, guard)
	hello := &tls.ClientHelloInfo{
		ServerName: "198.51.100.9",
		Conn:       fakeConn{local: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}},
	}
	c, err := cfg.GetCertificate(hello)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Leaf.IPAddresses) != 1 || !c.Leaf.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("certificate made for %v, want the connection's own address 127.0.0.1", c.Leaf.IPAddresses)
	}
}

// flakyListener fails its first few accepts with a temporary error, as a
// listener does when file descriptors run out.
type flakyListener struct {
	net.Listener
	failures int
}

type tempErr struct{}

func (tempErr) Error() string   { return "too many open files" }
func (tempErr) Temporary() bool { return true }
func (tempErr) Timeout() bool   { return false }

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures > 0 {
		l.failures--
		return nil, tempErr{}
	}
	return l.Listener.Accept()
}

// A temporary accept failure does not stop the port for good.
func TestTemporaryAcceptErrorsAreRetried(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	caCert, caKey, _ := proxy.NewCA("Hetty test CA", "Hetty", time.Hour)
	certs, _ := proxy.NewCertConfig(caCert, caKey)
	guard, _ := newAdminGuard("127.0.0.1", nil)
	ln := newSniffListener(&flakyListener{Listener: raw, failures: 3}, adminTLSConfig(certs, guard))
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	res, err := client.Get("http://" + raw.Addr().String() + "/")
	if err != nil {
		t.Fatalf("the port stopped serving after temporary accept errors: %v", err)
	}
	res.Body.Close()
}

// A TLS handshake that starts and then stalls is given up on, instead of
// holding a connection open for ever.
func TestStalledHandshakesAreDropped(t *testing.T) {
	saved := handshakeTimeout
	handshakeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = saved })
	s := newTLSTestServer(t, false, "")
	conn, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte{0x16, 0x03, 0x01}) // the start of a handshake, then nothing
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.Copy(io.Discard, conn); err != nil && isTimeout(err) {
		t.Fatal("a stalled handshake kept its connection open")
	}
}
