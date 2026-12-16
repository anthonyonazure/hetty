package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dstotijn/hetty/pkg/log"
)

func withInspectSize(t *testing.T, n int64) {
	t.Helper()
	saved := maxInspectSize
	maxInspectSize = n
	t.Cleanup(func() { maxInspectSize = saved })
}

func newTestProxy(t *testing.T) *Proxy {
	t.Helper()
	dir := t.TempDir()
	cert, key, err := LoadOrCreateCA(filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProxy(Config{CACert: cert, CAKey: key, Logger: log.NewNopLogger()})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func proxiedClient(t *testing.T, p *Proxy) *http.Client {
	t.Helper()
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	proxyURL, _ := url.Parse(srv.URL)
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableCompression: true}}
}

// wholeBodyReader is a modifier that reads the entire body, as the request
// log, intercept and match-and-replace do. It records how much it saw.
func wholeResponseReader(seen *int64) ResponseModifyMiddleware {
	return func(next ResponseModifyFunc) ResponseModifyFunc {
		return func(res *http.Response) error {
			b, _ := io.ReadAll(res.Body)
			atomic.StoreInt64(seen, int64(len(b)))
			res.Body = io.NopCloser(bytes.NewReader(b))
			return next(res)
		}
	}
}

// A response larger than the inspection limit reaches the client while the
// server is still sending it, instead of being held in memory first.
func TestLargeResponseStreamsThrough(t *testing.T) {
	withInspectSize(t, 64<<10)
	firstPart := int(maxInspectSize) + 1024
	const restSize = 1 << 20
	clientGotFirst := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(bytes.Repeat([]byte("a"), firstPart))
		w.(http.Flusher).Flush()
		select {
		case <-clientGotFirst:
		case <-time.After(5 * time.Second):
		}
		_, _ = w.Write(bytes.Repeat([]byte("b"), restSize))
	}))
	defer upstream.Close()

	p := newTestProxy(t)
	var seen int64
	p.UseResponseModifier(wholeResponseReader(&seen))
	client := proxiedClient(t, p)
	// Abort the client's request before the servers shut down, so a failing
	// run ends instead of waiting on a half-read response.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type result struct {
		res *http.Response
		err error
	}
	got := make(chan result, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, upstream.URL+"/big", nil)
		res, err := client.Do(req)
		if err == nil {
			// Read a safe amount of the start (below what the proxy has
			// forwarded, allowing for its write buffering).
			_, err = io.ReadFull(res.Body, make([]byte, int(maxInspectSize)-16<<10))
		}
		got <- result{res, err}
	}()
	var res *http.Response
	select {
	case r := <-got:
		if r.err != nil {
			t.Fatal(r.err)
		}
		res = r.res
	case <-time.After(3 * time.Second):
		close(clientGotFirst)
		t.Fatal("the start of a large response did not reach the client while the server was still sending it (the body was held in memory)")
	}
	close(clientGotFirst)
	rest, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if total := int(maxInspectSize) - 16<<10 + len(rest); total != firstPart+restSize {
		t.Fatalf("client received %d bytes, want %d", total, firstPart+restSize)
	}
	if !bytes.HasSuffix(rest, []byte("bbbb")) {
		t.Fatal("the end of the response was not delivered intact")
	}
	if n := atomic.LoadInt64(&seen); n > maxInspectSize {
		t.Fatalf("a modifier held %d bytes, more than the %d-byte limit", n, maxInspectSize)
	}
}

// A request body larger than the limit streams to the server while the client
// is still sending it.
func TestLargeRequestStreamsThrough(t *testing.T) {
	withInspectSize(t, 64<<10)
	firstPart := int(maxInspectSize) + 1024
	const restSize = 1 << 20
	upstreamGotFirst := make(chan struct{})
	var received int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 32<<10)
		signalled := false
		for {
			n, err := r.Body.Read(buf)
			received += int64(n)
			if !signalled && received >= maxInspectSize-16<<10 {
				close(upstreamGotFirst)
				signalled = true
			}
			if err != nil {
				break
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	p := newTestProxy(t)
	var seen int64
	p.UseRequestModifier(func(next RequestModifyFunc) RequestModifyFunc {
		return func(req *http.Request) {
			b, _ := io.ReadAll(req.Body)
			atomic.StoreInt64(&seen, int64(len(b)))
			req.Body = io.NopCloser(bytes.NewReader(b))
			next(req)
		}
	})
	client := proxiedClient(t, p)

	body, writer := io.Pipe()
	go func() {
		_, _ = writer.Write(bytes.Repeat([]byte("a"), firstPart))
		select {
		case <-upstreamGotFirst:
		case <-time.After(3 * time.Second):
			_ = writer.CloseWithError(errStalled)
			return
		}
		_, _ = writer.Write(bytes.Repeat([]byte("b"), restSize))
		_ = writer.Close()
	}()
	req, _ := http.NewRequest(http.MethodPost, upstream.URL+"/upload", body)
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("upload failed (the request body was held in memory until the client finished?): %v", err)
	}
	_ = res.Body.Close()
	if received != int64(firstPart+restSize) {
		t.Fatalf("server received %d bytes, want %d (the body was held in memory until the client finished?)", received, firstPart+restSize)
	}
	if n := atomic.LoadInt64(&seen); n > maxInspectSize {
		t.Fatalf("a modifier held %d bytes, more than the %d-byte limit", n, maxInspectSize)
	}
}

type stalledError struct{}

func (stalledError) Error() string {
	return "upload stalled: the proxy did not forward the start of the body"
}

var errStalled = stalledError{}

// Bodies within the limit behave as before: modifiers see all of it and can
// rewrite it.
func TestSmallBodiesCanStillBeRewritten(t *testing.T) {
	withInspectSize(t, 64<<10)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("original body"))
	}))
	defer upstream.Close()
	p := newTestProxy(t)
	p.UseResponseModifier(func(next ResponseModifyFunc) ResponseModifyFunc {
		return func(res *http.Response) error {
			b, _ := io.ReadAll(res.Body)
			b = bytes.ReplaceAll(b, []byte("original"), []byte("rewritten"))
			res.Body = io.NopCloser(bytes.NewReader(b))
			res.ContentLength = int64(len(b))
			res.Header.Set("Content-Length", "14")
			return next(res)
		}
	})
	res, err := proxiedClient(t, p).Get(upstream.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(b) != "rewritten body" {
		t.Fatalf("client got %q, want the rewritten body", b)
	}
}

// A compressed body larger than the limit is forwarded untouched, still
// compressed, without being inflated.
func TestLargeCompressedBodyPassesThrough(t *testing.T) {
	withInspectSize(t, 64<<10)
	var compressed bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&compressed, gzip.NoCompression) // stays larger than the limit
	_, _ = zw.Write(bytes.Repeat([]byte("z"), 200<<10))
	_ = zw.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(compressed.Bytes())
	}))
	defer upstream.Close()
	p := newTestProxy(t)
	var seen int64
	p.UseResponseModifier(wholeResponseReader(&seen))
	res, err := proxiedClient(t, p).Get(upstream.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.Header.Get("Content-Encoding") != "gzip" || !bytes.Equal(b, compressed.Bytes()) {
		t.Fatalf("large compressed body was changed (encoding %q, %d bytes)", res.Header.Get("Content-Encoding"), len(b))
	}
	if n := atomic.LoadInt64(&seen); n > maxInspectSize {
		t.Fatalf("a modifier held %d bytes", n)
	}
}

// lengthRewriter shortens a body and rewrites its length the way an extension
// does (pkg/ext sets ContentLength and the Content-Length header).
func lengthRewriter(body io.ReadCloser) (io.ReadCloser, int64) {
	b, _ := io.ReadAll(body)
	b = b[:len(b)/2]
	return io.NopCloser(bytes.NewReader(b)), int64(len(b))
}

// A large body with a known length reaches the other side whole and with its
// original length, even when a modifier rewrote both for its shortened view.
func TestLargeKnownLengthBodiesKeepTheirLength(t *testing.T) {
	withInspectSize(t, 64<<10)
	size := int(maxInspectSize) * 3
	want := bytes.Repeat([]byte("0123456789abcdef"), size/16)

	var gotReq []byte
	var gotReqLength int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotReqLength = r.ContentLength
		gotReq, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Length", strconv.Itoa(len(want)))
		_, _ = w.Write(want)
	}))
	defer upstream.Close()

	p := newTestProxy(t)
	p.UseRequestModifier(func(next RequestModifyFunc) RequestModifyFunc {
		return func(req *http.Request) {
			req.Body, req.ContentLength = lengthRewriter(req.Body)
			req.Header.Set("Content-Length", strconv.FormatInt(req.ContentLength, 10))
			next(req)
		}
	})
	p.UseResponseModifier(func(next ResponseModifyFunc) ResponseModifyFunc {
		return func(res *http.Response) error {
			res.Body, res.ContentLength = lengthRewriter(res.Body)
			res.Header.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
			return next(res)
		}
	})

	req, _ := http.NewRequest(http.MethodPost, upstream.URL+"/upload", bytes.NewReader(want))
	res, err := proxiedClient(t, p).Do(req)
	if err != nil {
		t.Fatalf("request through the proxy failed: %v", err)
	}
	got, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		t.Fatalf("reading the response failed: %v", err)
	}
	if gotReqLength != int64(len(want)) || !bytes.Equal(gotReq, want) {
		t.Errorf("server got a %d-byte body declared as %d bytes, want the original %d bytes", len(gotReq), gotReqLength, len(want))
	}
	if res.ContentLength != int64(len(want)) || !bytes.Equal(got, want) {
		t.Errorf("client got a %d-byte body declared as %d bytes, want the original %d bytes", len(got), res.ContentLength, len(want))
	}
}

// rawServer accepts one connection, reads only the request head, and replies
// with head; then it runs after(conn) without ever reading the request body.
func rawServer(t *testing.T, head string, after func(net.Conn, *bufio.Reader)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = conn.Write([]byte(head))
		if after != nil {
			after(conn, br)
		}
		<-done
	}()
	return ln.Addr().String()
}

// When a server answers a large upload before reading it, the response
// modifiers (the scanner and extensions look at the request) get only the
// start of the body, not the upload still streaming to the server.
func TestResponseModifiersSeeOnlyTheStartOfALargeUpload(t *testing.T) {
	withInspectSize(t, 64<<10)
	addr := rawServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok", nil)

	p := newTestProxy(t)
	seen := int64(-1)
	p.UseResponseModifier(func(next ResponseModifyFunc) ResponseModifyFunc {
		return func(res *http.Response) error {
			if res.Request != nil && res.Request.Body != nil {
				b, _ := io.ReadAll(res.Request.Body)
				atomic.StoreInt64(&seen, int64(len(b)))
			}
			return next(res)
		}
	})
	upload := bytes.Repeat([]byte("u"), 4<<20)
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/upload", bytes.NewReader(upload))
	res, err := proxiedClient(t, p).Do(req)
	if err != nil {
		t.Fatalf("request through the proxy failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	n := atomic.LoadInt64(&seen)
	if n < 0 {
		t.Fatal("the response modifier never ran")
	}
	if n > maxInspectSize {
		t.Fatalf("a response modifier read %d bytes of the upload, more than the %d-byte limit", n, maxInspectSize)
	}
}

// A protocol switch passes through: the client gets the handshake at once and
// the connection carries data both ways.
func TestProtocolSwitchPassesThrough(t *testing.T) {
	addr := rawServer(t, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
		func(conn net.Conn, br *bufio.Reader) {
			buf := make([]byte, 4)
			if _, err := io.ReadFull(br, buf); err == nil {
				_, _ = conn.Write(buf)
			}
		})
	p := newTestProxy(t)
	p.UseResponseModifier(wholeResponseReader(new(int64)))
	srv := httptest.NewServer(p)
	defer srv.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("GET http://" + addr + "/ HTTP/1.1\r\nHost: " + addr +
		"\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n"))
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		t.Fatalf("no protocol switch reached the client: %q, %v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	_, _ = conn.Write([]byte("ping"))
	echo := make([]byte, 4)
	if _, err := io.ReadFull(br, echo); err != nil || string(echo) != "ping" {
		t.Fatalf("the switched connection did not carry data: %q, %v", echo, err)
	}
}

// The proxy does not connect back to Hetty's own port on this machine, under
// any name: that would make a request from another machine look local to the
// admin interface. Other ports are proxied as usual.
func TestProxyRefusesHettysOwnAddress(t *testing.T) {
	var selfHits, otherHits int32
	self := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&selfHits, 1) }))
	defer self.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&otherHits, 1) }))
	defer other.Close()

	dir := t.TempDir()
	cert, key, err := LoadOrCreateCA(filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProxy(Config{CACert: cert, CAKey: key, Logger: log.NewNopLogger(), SelfAddr: strings.TrimPrefix(self.URL, "http://")})
	if err != nil {
		t.Fatal(err)
	}
	client := proxiedClient(t, p)
	for _, target := range []string{self.URL + "/api/", strings.Replace(self.URL, "127.0.0.1", "localhost", 1) + "/api/"} {
		res, err := client.Get(target)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				t.Errorf("the proxy forwarded %s to Hetty's own address", target)
			}
		}
	}
	if n := atomic.LoadInt32(&selfHits); n != 0 {
		t.Fatalf("Hetty's own address was reached through the proxy %d time(s)", n)
	}
	res, err := client.Get(other.URL + "/")
	if err != nil || res.StatusCode != http.StatusOK || atomic.LoadInt32(&otherHits) != 1 {
		t.Fatalf("another local port was not proxied: %v %v", res, err)
	}
	_ = res.Body.Close()
}

// Through an upstream proxy the connection-time check only sees the upstream,
// so a request for Hetty's own address is refused before it is handed on.
// Other destinations still go to the upstream.
func TestProxyRefusesHettyThroughAnUpstreamProxy(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.String())
		mu.Unlock()
	}))
	defer upstream.Close()
	self, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	selfAddr := self.Addr().String()

	dir := t.TempDir()
	cert, key, err := LoadOrCreateCA(filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	upURL, _ := url.Parse(upstream.URL)
	p, err := NewProxy(Config{CACert: cert, CAKey: key, Logger: log.NewNopLogger(), UpstreamProxy: upURL, SelfAddr: selfAddr})
	if err != nil {
		t.Fatal(err)
	}
	client := proxiedClient(t, p)
	_, port, _ := net.SplitHostPort(selfAddr)
	for _, target := range []string{"http://" + selfAddr + "/api/", "http://localhost:" + port + "/api/", "http://127.0.0.1:00" + port + "/api/"} {
		if res, err := client.Get(target); err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				t.Errorf("%s went through the upstream proxy to Hetty's own address", target)
			}
		}
	}
	mu.Lock()
	if len(seen) != 0 {
		t.Fatalf("the upstream proxy was asked for Hetty's own address: %v", seen)
	}
	mu.Unlock()
	res, err := client.Get("http://198.51.100.7/elsewhere") // answered by the local upstream stub
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("another destination did not reach the upstream proxy: %v %v", res, err)
	}
	_ = res.Body.Close()
}

func TestSelfPortIsNumeric(t *testing.T) {
	for addr, want := range map[string]string{"127.0.0.1:8080": "8080", ":http": "80", "localhost:https": "443", "nonsense": ""} {
		if got := numericPort(addr); got != want {
			t.Errorf("numericPort(%q) = %q, want %q", addr, got, want)
		}
	}
}
