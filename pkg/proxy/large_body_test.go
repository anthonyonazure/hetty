package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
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
