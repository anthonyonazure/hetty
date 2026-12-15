package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"syscall"
)

// errSelf refuses a proxied connection back to Hetty's own port. Such a loop
// would turn a request from another machine into one from this machine,
// slipping past the admin interface's rules for remote clients (--tls), and
// gives the proxy nothing a direct request does not.
var errSelf = errors.New("refused: that is Hetty's own address; open it directly instead of through the proxy")

// selfGuard is a dialer Control function refusing this machine's addresses on
// port. With port empty it allows everything.
func selfGuard(port string) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, p, err := net.SplitHostPort(address)
		if err != nil || port == "" || p != port {
			return nil
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || isLocalAddress(ip) {
			return errSelf
		}
		return nil
	}
}

// numericPort returns the port of addr (host:port) as a number, also when
// given by name (":http"); "" when there is none.
func numericPort(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return ""
	}
	n, err := net.LookupPort("tcp", port)
	if err != nil {
		return port
	}
	return strconv.Itoa(n)
}

// selfCheckTransport refuses, before sending, a request that would reach
// Hetty's own port on this machine through another proxy (an upstream proxy,
// or one from the environment): then the connection-time check only sees
// that proxy's address.
type selfCheckTransport struct {
	http.RoundTripper
	proxy func(*http.Request) (*url.URL, error)
	port  string
}

func (t selfCheckTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.port != "" {
		if via, _ := t.proxy(req); via != nil && isSelf(req.Context(), req.URL, t.port) {
			return nil, errSelf
		}
	}
	return t.RoundTripper.RoundTrip(req)
}

// isSelf reports whether u names this machine on port.
func isSelf(ctx context.Context, u *url.URL, port string) bool {
	p := u.Port()
	if p == "" {
		p = "80"
		if u.Scheme == "https" || u.Scheme == "wss" {
			p = "443"
		}
	}
	if n, err := strconv.Atoi(p); err == nil {
		p = strconv.Itoa(n) // "08080" is port 8080
	}
	if p != port {
		return false
	}
	// Names are resolved here, on this machine. An upstream proxy elsewhere
	// resolves them itself, but a name that leads back to this Hetty from there
	// would have to point at this machine's own addresses, which is checked.
	var ips []net.IP
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		ips = []net.IP{ip}
	} else {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
		if err != nil {
			return false
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsUnspecified() || isLocalAddress(ip) {
			return true
		}
	}
	return false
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
