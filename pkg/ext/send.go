package ext

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Where hetty.send may go. An extension handling a request may reach that
// request's host (same host and port). The project scope and the
// --ext-allowed-hosts list add more. Nothing else is reachable, and Hetty's own
// address never is: on this machine its admin API needs no token and can run
// external tools.
type sendPolicy struct {
	exact    map[string]bool // host names from AllowedHosts
	suffixes []string        // ".example.com" for "*.example.com"
	inScope  func(*http.Request) bool
	selfPort string // port Hetty listens on, refused on this machine's addresses
}

func newSendPolicy(cfg Config) (*sendPolicy, error) {
	p := &sendPolicy{exact: map[string]bool{}, inScope: cfg.InScope}
	for _, raw := range cfg.AllowedHosts {
		h := strings.TrimSpace(raw)
		if h == "" {
			continue
		}
		if strings.HasPrefix(h, "*.") {
			base := canonicalHost(h[2:])
			if base == "" || strings.ContainsAny(base, "*/") {
				return nil, fmt.Errorf("invalid allowed host %q", raw)
			}
			p.suffixes = append(p.suffixes, "."+base)
			continue
		}
		if c := canonicalHost(h); c != "" && !strings.ContainsAny(c, "*/") {
			p.exact[c] = true
			continue
		}
		return nil, fmt.Errorf("invalid allowed host %q", raw)
	}
	if cfg.HettyAddr != "" {
		if _, port, err := net.SplitHostPort(cfg.HettyAddr); err == nil {
			p.selfPort = port
			// Connections are dialled by number, so ":http" must match 80.
			if n, err := net.LookupPort("tcp", port); err == nil {
				p.selfPort = strconv.Itoa(n)
			}
		}
	}
	return p, nil
}

type sendTargetKey struct{}

// withSendTarget records the host:port of the request an extension is
// handling, which hetty.send may reach.
func withSendTarget(ctx context.Context, u *url.URL) context.Context {
	if u == nil {
		return ctx
	}
	return context.WithValue(ctx, sendTargetKey{}, hostPort(u))
}

// check refuses a request hetty.send may not make.
func (p *sendPolicy) check(req *http.Request) error {
	u := req.URL
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("only http and https URLs are allowed")
	}
	if target, _ := req.Context().Value(sendTargetKey{}).(string); target != "" && hostPort(u) == target {
		return nil
	}
	h := canonicalHost(u.Hostname())
	if p.exact[h] {
		return nil
	}
	for _, s := range p.suffixes {
		if strings.HasSuffix(h, s) {
			return nil
		}
	}
	if p.inScope != nil && p.inScope(req) {
		return nil
	}
	return fmt.Errorf("%s is not allowed: extensions may reach the host of the request they are handling, "+
		"hosts in the project scope, and hosts listed with --ext-allowed-hosts", u.Host)
}

// refuseSelf stops a connection to Hetty's own port on this machine, whatever
// name led there.
func (p *sendPolicy) refuseSelf(_, address string, _ syscall.RawConn) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || p.selfPort == "" || port != p.selfPort {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || isLocalAddress(ip) {
		return errors.New("refused: that is Hetty's own address")
	}
	return nil
}

func isLocalAddress(ip net.IP) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // cannot tell, so refuse
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// newSendClient is the HTTP client behind hetty.send: every request and every
// redirect is checked against the policy, and Hetty's own address is refused
// at connection time. It connects directly: through an environment proxy, the
// address check would see only the proxy's address.
func newSendClient(p *sendPolicy) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: p.refuseSelf}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     30 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if err := p.check(req); err != nil {
				return fmt.Errorf("redirect refused: %w", err)
			}
			return nil
		},
	}
}

// hostPort is u's host and port in one spelling, with the scheme's default
// port filled in.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(canonicalHost(u.Hostname()), port)
}

// canonicalHost lower-cases a host, drops brackets and the DNS root dot, and
// writes IP addresses in their standard form.
func canonicalHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]")), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}
