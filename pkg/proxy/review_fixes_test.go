package proxy

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dstotijn/hetty/pkg/log"
)

// A small gzip body that inflates enormously (a decompression bomb) must not be
// inflated in memory; it is forwarded untouched, still compressed, so the
// client still receives the complete response.
func TestGunzipPassesBombsThroughCompressed(t *testing.T) {
	const inflated = 48 << 20 // 48 MiB of zeros, about 48 KiB compressed
	var compressed bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
	chunk := make([]byte, 1<<20)
	for i := 0; i < inflated/len(chunk); i++ {
		_, _ = zw.Write(chunk)
	}
	_ = zw.Close()

	res := &http.Response{
		Header: http.Header{"Content-Encoding": {"gzip"}},
		Body:   io.NopCloser(bytes.NewReader(compressed.Bytes())),
	}
	if err := gunzipResponseBody(res); err != nil {
		t.Fatalf("gunzipResponseBody: %v", err)
	}
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("an %d MiB bomb was inflated (Content-Length %d)", inflated>>20, res.ContentLength)
	}
	got, _ := io.ReadAll(res.Body)
	if !bytes.Equal(got, compressed.Bytes()) {
		t.Fatal("the compressed body was not passed through unchanged")
	}

	// Ordinary gzip bodies are still inflated for logging and inspection.
	var small bytes.Buffer
	zw = gzip.NewWriter(&small)
	_, _ = zw.Write([]byte("hello"))
	_ = zw.Close()
	res = &http.Response{Header: http.Header{"Content-Encoding": {"gzip"}}, Body: io.NopCloser(&small)}
	if err := gunzipResponseBody(res); err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(res.Body); string(b) != "hello" || res.Header.Get("Content-Encoding") != "" {
		t.Fatalf("small gzip body not inflated: %q", b)
	}
}

// Secure WebSocket upstreams must present a certificate the proxy trusts,
// the same as ordinary proxied HTTPS.
func TestWebSocketUpstreamCertificateIsVerified(t *testing.T) {
	var reached int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&reached, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer upstream.Close()
	host := strings.TrimPrefix(upstream.URL, "https://")

	p := &Proxy{logger: log.NewNopLogger()}
	req := httptest.NewRequest(http.MethodGet, "https://"+host+"/ws", nil)
	req.Host = host
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Cookie", "session=secret")
	rec := httptest.NewRecorder()
	p.handleWebSocket(rec, req)

	if n := atomic.LoadInt32(&reached); n != 0 {
		t.Fatalf("upgrade request (with cookies) was sent to an upstream with an untrusted certificate")
	}

	// The same upstream is reached once its certificate is trusted, so the
	// failure above is the certificate check and not something else.
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	p.wsRootCAs = roots
	p.handleWebSocket(httptest.NewRecorder(), req)
	if n := atomic.LoadInt32(&reached); n != 1 {
		t.Fatalf("trusted upstream reached %d time(s), want 1", n)
	}
}

// IPv6 upstreams are dialled and verified by their address, not by a
// fragment of the bracketed host.
func TestWebSocketUpstreamIPv6(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	var reached int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&reached, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	_ = upstream.Listener.Close() // replaced by the IPv6 listener below
	upstream.Listener = ln
	upstream.StartTLS()
	defer upstream.Close()

	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate()) // valid for ::1
	p := &Proxy{logger: log.NewNopLogger(), wsRootCAs: roots}
	host := ln.Addr().String() // "[::1]:port"
	req := httptest.NewRequest(http.MethodGet, "https://"+host+"/ws", nil)
	req.Host = host
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	p.handleWebSocket(httptest.NewRecorder(), req)
	if n := atomic.LoadInt32(&reached); n != 1 {
		t.Fatalf("trusted IPv6 upstream reached %d time(s), want 1", n)
	}
}
