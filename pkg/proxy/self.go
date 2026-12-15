package proxy

import (
	"errors"
	"net"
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
