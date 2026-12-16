package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/dstotijn/hetty/pkg/proxy"
)

// With --tls, Hetty serves HTTPS on its own port next to plain HTTP. The proxy
// and the admin interface share that port, so it cannot switch to HTTPS only
// without breaking every browser and tool already using Hetty as a proxy.
// Instead each connection is looked at as it arrives: a TLS handshake starts
// with the byte 0x16, which no HTTP request does.

const tlsRecordHandshake = 0x16

// sniffTimeout bounds how long a new connection may stay silent before Hetty
// gives up on it.
var sniffTimeout = 30 * time.Second

// handshakeTimeout bounds a TLS handshake.
var handshakeTimeout = 15 * time.Second

// maxAdminCerts bounds the admin certificate cache.
const maxAdminCerts = 64

// sniffListener hands the HTTP server plain connections as they are and TLS
// connections wrapped for a handshake. Connections are classified off the
// accept loop, so one that sends nothing holds up no other.
type sniffListener struct {
	net.Listener
	tlsConfig *tls.Config

	conns chan net.Conn
	errs  chan error
	done  chan struct{}

	mu      sync.Mutex
	closed  bool
	pending map[net.Conn]bool // connections still being classified
}

func newSniffListener(ln net.Listener, cfg *tls.Config) *sniffListener {
	l := &sniffListener{
		Listener:  ln,
		tlsConfig: cfg,
		conns:     make(chan net.Conn),
		errs:      make(chan error, 1),
		done:      make(chan struct{}),
		pending:   map[net.Conn]bool{},
	}
	go l.acceptLoop()
	return l
}

func (l *sniffListener) acceptLoop() {
	var delay time.Duration
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			// A temporary failure (such as running out of file descriptors)
			// is retried with a growing pause, as http.Server does; only a
			// lasting one ends the loop.
			if ne, ok := err.(interface{ Temporary() bool }); ok && ne.Temporary() && !l.isClosed() {
				if delay = 2 * delay; delay == 0 {
					delay = 5 * time.Millisecond
				} else if delay > time.Second {
					delay = time.Second
				}
				select {
				case <-time.After(delay):
					continue
				case <-l.done:
					return
				}
			}
			select {
			case l.errs <- err:
			case <-l.done:
			}
			return
		}
		delay = 0
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			c.Close()
			return
		}
		l.pending[c] = true
		l.mu.Unlock()
		go l.classify(c)
	}
}

func (l *sniffListener) classify(c net.Conn) {
	defer func() {
		l.mu.Lock()
		delete(l.pending, c)
		l.mu.Unlock()
	}()
	_ = c.SetReadDeadline(time.Now().Add(sniffTimeout))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		c.Close()
		return
	}
	var out net.Conn = &peekedConn{Conn: c, r: br}
	if first[0] == tlsRecordHandshake {
		// The handshake is done here, within a time limit: the HTTP server
		// would wait on a stalled one for ever.
		tc := tls.Server(out, l.tlsConfig)
		_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
		if err := tc.Handshake(); err != nil {
			c.Close()
			return
		}
		_ = c.SetDeadline(time.Time{})
		out = tc
	}
	select {
	case l.conns <- out:
	case <-l.done:
		c.Close()
	}
}

func (l *sniffListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case err := <-l.errs:
		return nil, err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *sniffListener) isClosed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closed
}

func (l *sniffListener) Close() error {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.done)
		for c := range l.pending {
			c.Close()
		}
	}
	l.mu.Unlock()
	return l.Listener.Close()
}

// peekedConn reads through the buffer that holds the peeked byte.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// adminTLSConfig issues certificates signed by Hetty's CA, so a browser that
// trusts it (hetty cert install) trusts https://localhost:<port> with no
// warning. Certificates are made only for names the admin guard accepts, and
// for the address a connection arrived on when the client sends no name (as
// with https://127.0.0.1:<port>).
func adminTLSConfig(certs *proxy.CertConfig, guard *adminGuard) *tls.Config {
	var (
		mu    sync.Mutex
		cache = map[string]*tls.Certificate{}
	)
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			// An IP address offered as the name is not taken from the client
			// (clients should never send one); the address the connection
			// arrived on is used instead. Certificates are so only ever made
			// for this Hetty's host names and its own addresses, a small set.
			name := normaliseHostname(hello.ServerName)
			if name == "" || net.ParseIP(name) != nil {
				name = ""
				if hello.Conn != nil {
					if a, ok := hello.Conn.LocalAddr().(*net.TCPAddr); ok {
						name = a.IP.String()
					}
				}
			}
			if !guard.certName(name) {
				return nil, fmt.Errorf("no certificate for %q: not a name this Hetty answers to", name)
			}
			mu.Lock()
			defer mu.Unlock()
			if c, ok := cache[name]; ok && time.Until(c.Leaf.NotAfter) > time.Hour {
				return c, nil
			}
			c, err := certs.CertFor(name)
			if err != nil {
				return nil, err
			}
			if len(cache) >= maxAdminCerts { // a safety net; the set above is small
				cache = map[string]*tls.Certificate{}
			}
			cache[name] = c
			return c, nil
		},
	}
}
