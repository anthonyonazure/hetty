package proxy

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/oklog/ulid"

	"github.com/dstotijn/hetty/pkg/log"
)

//nolint:gosec
var ulidEntropy = rand.New(rand.NewSource(time.Now().UnixNano()))

type contextKey int

const (
	reqIDKey contextKey = iota
	// inspectBodyKey holds the start of a request body too large to hold,
	// for response modifiers that look at the request.
	inspectBodyKey
)

// Proxy implements http.Handler and offers MITM behaviour for modifying
// HTTP requests and responses.
type Proxy struct {
	certConfig *CertConfig
	handler    http.Handler
	logger     log.Logger
	selfPort   string // Hetty's own port, never dialled on this machine

	// TODO: Add mutex for modifier funcs.
	reqModifiers []RequestModifyMiddleware
	resModifiers []ResponseModifyMiddleware

	wsLogger WebSocketLogger

	// wsRootCAs verifies secure WebSocket upstreams; nil means the system
	// roots, like ordinary proxied HTTPS. Set only by tests.
	wsRootCAs *x509.CertPool
}

type Config struct {
	CACert *x509.Certificate
	CAKey  crypto.PrivateKey
	Logger log.Logger

	// UpstreamProxy, when set, routes all proxied traffic through an upstream
	// HTTP, HTTPS, or SOCKS5 proxy (http://, https://, or socks5:// URL).
	// When nil, the standard environment proxy (HTTP_PROXY/…) is used.
	UpstreamProxy *url.URL

	// SelfAddr is Hetty's own listening address (host:port). The proxy never
	// connects back to that port on this machine.
	SelfAddr string
}

// NewProxy returns a new Proxy.
func NewProxy(cfg Config) (*Proxy, error) {
	certConfig, err := NewCertConfig(cfg.CACert, cfg.CAKey)
	if err != nil {
		return nil, err
	}

	p := &Proxy{
		certConfig:   certConfig,
		reqModifiers: make([]RequestModifyMiddleware, 0),
		resModifiers: make([]ResponseModifyMiddleware, 0),
		logger:       cfg.Logger,
	}

	if p.logger == nil {
		p.logger = log.NewNopLogger()
	}

	proxyFunc := http.ProxyFromEnvironment
	if cfg.UpstreamProxy != nil {
		proxyFunc = http.ProxyURL(cfg.UpstreamProxy)
	}

	p.selfPort = numericPort(cfg.SelfAddr)

	transport := &http.Transport{
		// Values taken from `http.DefaultTransport`.
		Proxy: proxyFunc,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   selfGuard(p.selfPort),
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,

		// Non-default transport values.
		DisableCompression: true,
	}

	p.handler = &httputil.ReverseProxy{
		Transport:      selfCheckTransport{RoundTripper: transport, proxy: proxyFunc, port: p.selfPort},
		Director:       p.modifyRequest,
		ModifyResponse: p.modifyResponse,
		ErrorHandler:   p.errorHandler,
	}

	return p, nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w)
		return
	}

	// Intercept WebSocket upgrades for frame logging when a logger is set;
	// otherwise let the ReverseProxy tunnel them transparently.
	if p.wsLogger != nil && isWebSocketUpgrade(r) {
		p.handleWebSocket(w, r)
		return
	}

	reqID := ulid.MustNew(ulid.Timestamp(time.Now()), ulidEntropy)
	ctx := context.WithValue(r.Context(), reqIDKey, reqID)
	*r = *r.WithContext(ctx)

	p.handler.ServeHTTP(w, r)
}

func (p *Proxy) UseRequestModifier(fn ...RequestModifyMiddleware) {
	p.reqModifiers = append(p.reqModifiers, fn...)
}

func (p *Proxy) UseResponseModifier(fn ...ResponseModifyMiddleware) {
	p.resModifiers = append(p.resModifiers, fn...)
}

func (p *Proxy) modifyRequest(r *http.Request) {
	// Fix r.URL for HTTPS requests after CONNECT.
	if r.URL.Scheme == "" {
		r.URL.Host = r.Host
		r.URL.Scheme = "https"
	}

	// Setting `X-Forwarded-For` to `nil` ensures that http.ReverseProxy doesn't
	// set this header.
	r.Header["X-Forwarded-For"] = nil

	// Strip unsupported encodings.
	if acceptEncs := r.Header.Get("Accept-Encoding"); acceptEncs != "" {
		directives := strings.Split(acceptEncs, ",")
		updated := make([]string, 0, len(directives))

		for _, directive := range directives {
			stripped := strings.TrimSpace(directive)
			if strings.HasPrefix(stripped, "*") || strings.HasPrefix(stripped, "gzip") {
				updated = append(updated, stripped)
			}
		}

		if len(updated) == 0 {
			r.Header.Del("Accept-Encoding")
		} else {
			r.Header.Set("Accept-Encoding", strings.Join(updated, ", "))
		}
	}

	fn := nopReqModifier

	for i := len(p.reqModifiers) - 1; i >= 0; i-- {
		fn = p.reqModifiers[i](fn)
	}

	if r.Body == nil || r.Body == http.NoBody {
		fn(r)
		return
	}

	split, err := splitBody(r.Body)
	if err != nil {
		// Let the upstream request fail with the read error.
		r.Body = split.stream(err)
		fn(r)
		return
	}
	if !split.large {
		if len(split.prefix) == 0 {
			r.Body = http.NoBody
		} else {
			r.Body = io.NopCloser(bytes.NewReader(split.prefix))
		}
		r.ContentLength = int64(len(split.prefix))
		fn(r)
		return
	}

	// Too large to hold: the modifiers see the first maxInspectSize bytes,
	// then the whole body streams to the server unchanged. Response modifiers
	// get the same start (see modifyResponse), never the streaming body.
	contentLength, header := r.ContentLength, r.Header.Get("Content-Length")
	r.Body = io.NopCloser(bytes.NewReader(split.prefix))
	r.ContentLength = int64(len(split.prefix))
	fn(r)
	*r = *r.WithContext(context.WithValue(r.Context(), inspectBodyKey, split.prefix))
	r.Body = split.stream(nil)
	r.ContentLength = contentLength
	restoreContentLength(r.Header, header)
}

func (p *Proxy) modifyResponse(res *http.Response) error {
	fn := nopResModifier

	for i := len(p.resModifiers) - 1; i >= 0; i-- {
		fn = p.resModifiers[i](fn)
	}

	// A request body too large to hold may still be streaming to the server.
	// Modifiers that look at the request get its start, never the live body.
	if res.Request != nil {
		if start, ok := res.Request.Context().Value(inspectBodyKey).([]byte); ok {
			sent := res.Request
			view := *sent
			view.Body = io.NopCloser(bytes.NewReader(start))
			view.ContentLength = int64(len(start))
			res.Request = &view
			defer func() { res.Request = sent }()
		}
	}

	// A protocol switch (such as a WebSocket handshake) has no body to read:
	// its body is the upgraded connection, which must reach the client as is.
	if res.StatusCode == http.StatusSwitchingProtocols {
		upgraded := res.Body
		res.Body = http.NoBody
		err := fn(res)
		res.Body = upgraded
		return err
	}

	split, err := splitBody(res.Body)
	if err != nil {
		return fmt.Errorf("proxy: could not read response body: %w", err)
	}
	if !split.large {
		res.Body = io.NopCloser(bytes.NewReader(split.prefix))

		// TODO: Make decompressing gzip formatted response bodies a configurable project setting.
		if err := gunzipResponseBody(res); err != nil {
			return fmt.Errorf("proxy: failed to gunzip response body: %w", err)
		}

		return fn(res)
	}

	// Too large to hold: the modifiers see the first maxInspectSize bytes
	// (still compressed, if it was), then the whole body streams to the
	// client unchanged. Header changes they make are kept.
	contentLength, header := res.ContentLength, res.Header.Get("Content-Length")
	res.Body = io.NopCloser(bytes.NewReader(split.prefix))
	res.ContentLength = int64(len(split.prefix))
	err = fn(res)
	res.Body = split.stream(nil)
	res.ContentLength = contentLength
	restoreContentLength(res.Header, header)

	return err
}

// maxInspectSize bounds how much of one request or response body the proxy
// holds in memory for its modifiers: the request log, intercept, match and
// replace, extensions, the passive scanner and the site map. Larger bodies
// are not held: the modifiers see only their first maxInspectSize bytes, any
// change they make to the body is not applied, and the body streams through
// unchanged. A variable so tests can use a smaller value.
var maxInspectSize int64 = 32 << 20

// splitBodyResult is a body read up to maxInspectSize bytes.
type splitBodyResult struct {
	prefix []byte        // up to maxInspectSize bytes
	extra  []byte        // the probe byte past maxInspectSize, when large
	rest   io.ReadCloser // the unread remainder of the original body
	large  bool          // the body is longer than maxInspectSize
}

// splitBody reads at most maxInspectSize bytes of body, then probes one more
// byte to learn whether there is more. It never buffers past the limit, so
// memory stays bounded whatever Content-Length says, including for chunked
// bodies with no length.
func splitBody(body io.ReadCloser) (splitBodyResult, error) {
	res := splitBodyResult{rest: body}
	if body == nil || body == http.NoBody {
		return res, nil
	}
	var buf bytes.Buffer
	n, err := io.CopyN(&buf, body, maxInspectSize)
	res.prefix = buf.Bytes()
	if err == io.EOF {
		_ = body.Close()
		return res, nil
	}
	if err != nil {
		return res, err
	}
	if n < maxInspectSize {
		_ = body.Close()
		return res, nil
	}
	var probe [1]byte
	m, err := io.ReadFull(body, probe[:])
	if m == 1 {
		res.extra = probe[:1]
		res.large = true
		return res, nil
	}
	if err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF) {
		_ = body.Close()
		return res, nil
	}
	return res, err
}

// stream returns the full body: the prefix, the probe byte and the rest, or
// the prefix followed by readErr when reading failed.
func (s splitBodyResult) stream(readErr error) io.ReadCloser {
	parts := []io.Reader{bytes.NewReader(s.prefix), bytes.NewReader(s.extra)}
	if readErr != nil {
		parts = append(parts, errReader{readErr})
	} else if s.large {
		parts = append(parts, s.rest)
	}
	return streamBody{Reader: io.MultiReader(parts...), closer: s.rest}
}

type streamBody struct {
	io.Reader
	closer io.Closer
}

func (b streamBody) Close() error {
	if b.closer == nil {
		return nil
	}
	return b.closer.Close()
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// restoreContentLength puts back the Content-Length header a modifier may
// have rewritten for the shortened view of a large body.
func restoreContentLength(h http.Header, original string) {
	if original == "" {
		h.Del("Content-Length")
		return
	}
	h.Set("Content-Length", original)
}

func WithRequestID(ctx context.Context, id ulid.ULID) context.Context {
	return context.WithValue(ctx, reqIDKey, id)
}

func RequestIDFromContext(ctx context.Context) (ulid.ULID, bool) {
	id, ok := ctx.Value(reqIDKey).(ulid.ULID)
	return id, ok
}

// handleConnect hijacks the incoming HTTP request and sets up an HTTP tunnel.
// During the TLS handshake with the client, we use the proxy's CA config to
// create a certificate on-the-fly.
func (p *Proxy) handleConnect(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		p.logger.Errorw("ResponseWriter is not a http.Hijacker.",
			"type", fmt.Sprintf("%T", w))
		writeError(w, http.StatusServiceUnavailable)

		return
	}

	w.WriteHeader(http.StatusOK)

	clientConn, _, err := hj.Hijack()
	if err != nil {
		p.logger.Errorw("Hijacking client connection failed.",
			"error", err)
		writeError(w, http.StatusServiceUnavailable)

		return
	}
	defer clientConn.Close()

	// Secure connection to client.
	tlsConn, err := p.clientTLSConn(clientConn)
	if err != nil {
		p.logger.Errorw("Securing client connection failed.",
			"error", err,
			"remoteAddr", clientConn.RemoteAddr().String())

		return
	}

	clientConnNotify := ConnNotify{tlsConn, make(chan struct{})}
	l := &OnceAcceptListener{clientConnNotify.Conn}

	err = http.Serve(l, p)
	if err != nil && !errors.Is(err, ErrAlreadyAccepted) {
		p.logger.Errorw("Serving HTTP request failed.",
			"error", err)
	}

	<-clientConnNotify.closed
}

func (p *Proxy) clientTLSConn(conn net.Conn) (*tls.Conn, error) {
	tlsConfig := p.certConfig.TLSConfig()

	tlsConn := tls.Server(conn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		tlsConn.Close()
		return nil, fmt.Errorf("handshake error: %w", err)
	}

	return tlsConn, nil
}

func (p *Proxy) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case !errors.Is(err, context.Canceled):
		p.logger.Errorw("Failed to proxy request.",
			"error", err)
	case errors.Is(err, context.Canceled):
		p.logger.Debugw("Proxy request was cancelled.")
	}

	w.WriteHeader(http.StatusBadGateway)
}

func writeError(w http.ResponseWriter, code int) {
	http.Error(w, http.StatusText(code), code)
}
