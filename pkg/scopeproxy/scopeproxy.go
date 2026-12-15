// Package scopeproxy keeps the headless Chrome that Hetty drives (the
// JavaScript crawler and screenshots) inside a scope. Chrome is started with
// this package's local forward proxy as its only way out, and the proxy decides
// every connection:
//
//   - hosts in scope are reached whatever address they resolve to, since the
//     target may well be on a private network;
//   - any other host is reached only at a public internet address, so a page
//     can still load the scripts, styles and fonts it needs from a CDN, but
//     cannot make Chrome reach loopback, private, link-local (including cloud
//     metadata) or other non-public addresses. The check is made on the
//     address actually dialled, so a name that resolves, or re-resolves, to
//     such an address is refused too.
//
// What a page is allowed to load is a separate question from where a crawl
// goes: the crawler also refuses page navigations that leave its scope (see
// pkg/browser).
package scopeproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/chromedp/chromedp"
)

// Scope is a set of host names (ports are not part of the match, the same as
// the crawlers' scope).
type Scope struct {
	hosts map[string]bool
}

// NewScope returns a scope of the given hosts. Each may be a host name, an IP
// address, host:port, or a URL; empty entries are ignored.
func NewScope(hosts ...string) *Scope {
	s := &Scope{hosts: map[string]bool{}}
	for _, h := range hosts {
		if c := HostOf(h); c != "" {
			s.hosts[c] = true
		}
	}
	return s
}

// Contains reports whether host (a host name, IP, host:port or URL) is in
// scope.
func (s *Scope) Contains(host string) bool {
	return s != nil && s.hosts[HostOf(host)]
}

// Hosts lists the scope's hosts, sorted.
func (s *Scope) Hosts() []string {
	out := make([]string, 0, len(s.hosts))
	for h := range s.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// HostOf returns the canonical host of a URL, host:port or host: lower case,
// without brackets or the DNS root dot, IP addresses in standard form.
func HostOf(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		s = u.Hostname()
	} else if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(strings.ToLower(strings.Trim(s, "[]")), ".")
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return s
}

// IsPublicAddr reports whether ip is an ordinary public internet address. It
// refuses loopback, private (RFC 1918 and IPv6 unique local), link-local
// (which includes the 169.254.169.254 cloud metadata service), unspecified,
// multicast, carrier-grade NAT, and the other special-purpose IPv4 ranges.
func IsPublicAddr(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, n := range specialNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

var specialNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, cidr := range []string{
		"0.0.0.0/8",       // "this network"
		"100.64.0.0/10",   // carrier-grade NAT
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // documentation
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // documentation
		"203.0.113.0/24",  // documentation
		"240.0.0.0/4",     // reserved, and broadcast
		"::/96",           // IPv4-compatible IPv6 (deprecated), and :: and ::1
		"fec0::/10",       // site-local IPv6 (deprecated, still routed locally by some networks)
		"64:ff9b::/96",    // NAT64, which can lead to private IPv4
		"64:ff9b:1::/48",  // local-use NAT64
		"100::/64",        // discard
		"2001:db8::/32",   // documentation
	} {
		_, n, _ := net.ParseCIDR(cidr)
		out = append(out, n)
	}
	return out
}()

// Proxy is a running scope proxy.
type Proxy struct {
	scope      *Scope
	allowAddr  func(net.IP) bool
	ln         net.Listener
	srv        *http.Server
	transport  *http.Transport
	mu         sync.Mutex
	refused    map[string]bool
	refusedLog []string
	closed     bool
	tunnels    map[net.Conn]bool // both ends of every open CONNECT tunnel
}

// maxRefusedLog bounds how many refused hosts are remembered for reporting.
const maxRefusedLog = 100

// Start runs a proxy for scope on a free loopback port. Off-scope hosts are
// reached only at addresses allowAddr accepts; nil means IsPublicAddr.
func Start(scope *Scope, allowAddr func(net.IP) bool) (*Proxy, error) {
	if allowAddr == nil {
		allowAddr = IsPublicAddr
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("scopeproxy: %w", err)
	}
	p := &Proxy{scope: scope, allowAddr: allowAddr, ln: ln, refused: map[string]bool{}, tunnels: map[net.Conn]bool{}}
	p.transport = &http.Transport{
		Proxy:                 nil, // never hand traffic to another proxy
		DialContext:           p.dial,
		DisableCompression:    true, // pass bodies through as the server sent them
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

// URL is the proxy's address, for Chrome's --proxy-server.
func (p *Proxy) URL() string { return "http://" + p.ln.Addr().String() }

// Close stops the proxy and all its connections, tunnels included (the HTTP
// server does not track a connection once it is taken over for a tunnel).
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	for c := range p.tunnels {
		c.Close()
	}
	p.mu.Unlock()
	p.transport.CloseIdleConnections()
	return p.srv.Close()
}

// track records the ends of a tunnel so Close can end it. It reports false,
// having closed them, when the proxy is already closed.
func (p *Proxy) track(conns ...net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		for _, c := range conns {
			c.Close()
		}
		return false
	}
	for _, c := range conns {
		p.tunnels[c] = true
	}
	return true
}

func (p *Proxy) untrack(conns ...net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range conns {
		delete(p.tunnels, c)
	}
}

// Refused lists the hosts (host:port) the proxy refused, in order, at most
// the first 100.
func (p *Proxy) Refused() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.refusedLog...)
}

func (p *Proxy) noteRefused(hostport string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.refused[hostport] && len(p.refusedLog) < maxRefusedLog {
		p.refused[hostport] = true
		p.refusedLog = append(p.refusedLog, hostport)
	}
}

// ChromeOptions points Chrome at the proxy, with nothing bypassing it.
func (p *Proxy) ChromeOptions() []chromedp.ExecAllocatorOption {
	return []chromedp.ExecAllocatorOption{
		chromedp.ProxyServer(p.URL()),
		// Chrome sends loopback addresses around a proxy unless told not to.
		chromedp.Flag("proxy-bypass-list", "<-loopback>"),
		// Chrome never resolves names itself, so nothing can reach a host
		// except through the proxy, whose own address is the one exception.
		chromedp.Flag("host-resolver-rules", "MAP * ~NOTFOUND, EXCLUDE "+p.ln.Addr().(*net.TCPAddr).IP.String()),
		// WebRTC may not use UDP outside the proxy.
		chromedp.Flag("force-webrtc-ip-handling-policy", "disable_non_proxied_udp"),
		// No pop-ups or new windows: they would escape a crawl's checks on
		// page navigations.
		chromedp.Flag("disable-popup-blocking", false),
		chromedp.Flag("block-new-web-contents", true),
	}
}

// ErrRefused is returned for connections outside the proxy's policy.
var ErrRefused = errors.New("refused: outside the scope, and not a public internet address")

// dial connects to addr (host:port) if the policy allows it.
func (p *Proxy) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 15 * time.Second}
	if !p.scope.Contains(host) {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return ErrRefused
			}
			if ip := net.ParseIP(h); ip == nil || !p.allowAddr(ip) {
				return ErrRefused
			}
			return nil
		}
	}
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil && errors.Is(err, ErrRefused) {
		p.noteRefused(addr)
		return nil, ErrRefused
	}
	return conn, err
}

// hopHeaders are meaningful only between Chrome and the proxy.
var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func removeHopHeaders(h http.Header) {
	for _, f := range strings.Split(h.Get("Connection"), ",") {
		if f = strings.TrimSpace(f); f != "" {
			h.Del(f)
		}
	}
	for _, f := range hopHeaders {
		h.Del(f)
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.tunnel(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		http.Error(w, "scopeproxy: only proxy requests are served", http.StatusBadRequest)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	removeHopHeaders(out.Header)
	res, err := p.transport.RoundTrip(out)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrRefused) {
			status = http.StatusForbidden
		}
		http.Error(w, "scopeproxy: "+err.Error(), status)
		return
	}
	defer res.Body.Close()
	removeHopHeaders(res.Header)
	for k, vs := range res.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
}

// tunnel serves CONNECT, which Chrome uses for HTTPS and WebSockets.
func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request) {
	addr := r.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}
	upstream, err := p.dial(r.Context(), "tcp", addr)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrRefused) {
			status = http.StatusForbidden
		}
		http.Error(w, "scopeproxy: "+err.Error(), status)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "scopeproxy: cannot tunnel", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	if !p.track(client, upstream) {
		return
	}
	defer p.untrack(client, upstream)
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		client.Close()
		upstream.Close()
		return
	}
	go pipe(upstream, buf.Reader, client) // buf holds anything Chrome sent early
	pipe(client, upstream, upstream)
}

// pipe copies src to dst, then closes both connections so the other
// direction ends too.
func pipe(dst io.WriteCloser, src io.Reader, other io.Closer) {
	_, _ = io.Copy(dst, src)
	dst.Close()
	other.Close()
}
