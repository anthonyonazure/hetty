// Package msf is an optional driver for an external Metasploit Framework RPC
// daemon (msfrpcd), enabling Sn1per-style auto-exploitation ("NUKE"). It speaks
// Metasploit's MessagePack RPC over HTTP. When no URL is configured the client
// is disabled and every call returns a clear error rather than failing hard.
package msf

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Config configures the Metasploit RPC client.
type Config struct {
	URL  string // full RPC endpoint, e.g. https://127.0.0.1:55553/api/
	User string
	Pass string
	// Trusted are certificates to accept besides the system's: msfrpcd's own
	// certificate, accepted exactly as presented whatever names it carries
	// (msfrpcd makes itself a self-signed one), or a CA that signed it.
	Trusted []*x509.Certificate
	// Insecure skips certificate checks entirely. Off by default.
	Insecure bool
}

// Client talks to msfrpcd.
type Client struct {
	url   string
	user  string
	pass  string
	token string
	http  *http.Client
}

// New returns a Metasploit RPC client. An empty URL leaves it disabled.
// Certificates are checked unless cfg.Insecure is set.
func New(cfg Config) *Client {
	transport := &http.Transport{}
	switch {
	case cfg.Insecure:
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // asked for with --msf-insecure
	case len(cfg.Trusted) > 0:
		transport.TLSClientConfig = trustedConfig(cfg.URL, cfg.Trusted)
	}
	return &Client{
		url:  cfg.URL,
		user: cfg.User,
		pass: cfg.Pass,
		http: &http.Client{
			Transport: transport,
			Timeout:   60 * time.Second,
			// msfrpcd has no reason to redirect, and following one could
			// resend the login (username and password are in the body)
			// somewhere else, even over plain HTTP.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("msf: the RPC endpoint redirected; redirects are not followed")
			},
		},
	}
}

// Enabled reports whether an RPC endpoint is configured.
func (c *Client) Enabled() bool { return c != nil && c.url != "" }

// LoggedIn reports whether the client holds a session token.
func (c *Client) LoggedIn() bool { return c != nil && c.token != "" }

// EnsureLogin authenticates only if not already logged in.
func (c *Client) EnsureLogin(ctx context.Context) error {
	if c.LoggedIn() {
		return nil
	}
	return c.Login(ctx)
}

// Login authenticates and stores the session token.
func (c *Client) Login(ctx context.Context) error {
	if !c.Enabled() {
		return fmt.Errorf("msf: RPC endpoint not configured")
	}
	m, err := c.call(ctx, "auth.login", c.user, c.pass)
	if err != nil {
		return err
	}
	tok, _ := m["token"].(string)
	if tok == "" {
		return fmt.Errorf("msf: login did not return a token")
	}
	c.token = tok
	return nil
}

// Version returns the Metasploit/Ruby/API version map (core.version).
func (c *Client) Version(ctx context.Context) (map[string]interface{}, error) {
	return c.call(ctx, "core.version")
}

// SearchModules returns module full-names matching query (module.search).
func (c *Client) SearchModules(ctx context.Context, query string) ([]string, error) {
	v, err := c.rawCall(ctx, "module.search", query)
	if err != nil {
		return nil, err
	}
	arr, ok := v.([]interface{})
	if !ok {
		return nil, fmt.Errorf("msf: unexpected module.search response")
	}
	var out []string
	for _, item := range arr {
		if m, ok := item.(map[string]interface{}); ok {
			if name, ok := m["fullname"].(string); ok {
				out = append(out, name)
			}
		}
	}
	return out, nil
}

// Execute runs a module (module.execute). fullName is e.g.
// "exploit/unix/ftp/vsftpd_234_backdoor"; opts holds datastore values such as
// RHOSTS/RPORT/LHOST. Returns the launched job id (when the framework reports one).
func (c *Client) Execute(ctx context.Context, fullName string, opts map[string]interface{}) (map[string]interface{}, error) {
	modType, modRef := splitModule(fullName)
	return c.call(ctx, "module.execute", modType, modRef, opts)
}

// Sessions lists active sessions (session.list).
func (c *Client) Sessions(ctx context.Context) (map[string]interface{}, error) {
	return c.call(ctx, "session.list")
}

func splitModule(fullName string) (modType, ref string) {
	parts := strings.SplitN(fullName, "/", 2)
	if len(parts) == 2 {
		switch parts[0] {
		case "exploit", "auxiliary", "post", "payload", "encoder", "nop", "evasion":
			return parts[0], parts[1]
		}
	}
	return "exploit", fullName
}

// call issues an RPC and requires a map response.
func (c *Client) call(ctx context.Context, method string, args ...interface{}) (map[string]interface{}, error) {
	v, err := c.rawCall(ctx, method, args...)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("msf: %s returned a non-map response", method)
	}
	return m, nil
}

// rawCall issues an RPC and returns the decoded value (map or array).
func (c *Client) rawCall(ctx context.Context, method string, args ...interface{}) (interface{}, error) {
	if !c.Enabled() {
		return nil, fmt.Errorf("msf: RPC endpoint not configured")
	}

	arr := []interface{}{method}
	if method != "auth.login" && c.token != "" {
		arr = append(arr, c.token)
	}
	arr = append(arr, args...)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(mpEncode(arr)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "binary/message-pack")

	resp, err := c.http.Do(req)
	if err != nil {
		var unknown x509.UnknownAuthorityError
		var invalid x509.CertificateInvalidError
		var hostname x509.HostnameError
		var verify *tls.CertificateVerificationError
		if errors.As(err, &unknown) || errors.As(err, &invalid) || errors.As(err, &hostname) || errors.As(err, &verify) {
			return nil, fmt.Errorf("msf: the Metasploit RPC certificate is not trusted, so nothing was sent (%w). "+
				"Pass msfrpcd's certificate with --msf-cert, or run msfrpcd on this machine without SSL (-S) and use "+
				"http://127.0.0.1:55553/api/; --msf-insecure skips the check", err)
		}
		return nil, fmt.Errorf("msf: RPC request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))

	decoded, err := mpDecode(body)
	if err != nil {
		return nil, fmt.Errorf("msf: decode RPC response: %w", err)
	}

	if m, ok := decoded.(map[string]interface{}); ok {
		if isErr(m) {
			return nil, fmt.Errorf("msf: %s", errMsg(m))
		}
	}
	return decoded, nil
}

func isErr(m map[string]interface{}) bool {
	e, _ := m["error"].(bool)
	return e
}

func errMsg(m map[string]interface{}) string {
	if s, ok := m["error_message"].(string); ok && s != "" {
		return s
	}
	if s, ok := m["error_string"].(string); ok && s != "" {
		return s
	}
	return "Metasploit RPC error"
}

// trustedConfig checks the server's certificate against the system roots plus
// trusted, and also accepts a leaf certificate that is exactly one of trusted
// (a pinned self-signed msfrpcd certificate), whatever names it carries.
func trustedConfig(rawURL string, trusted []*x509.Certificate) *tls.Config {
	host := ""
	if u, err := url.Parse(rawURL); err == nil {
		host = u.Hostname()
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	for _, c := range trusted {
		roots.AddCert(c)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Go's own check is replaced by VerifyConnection below, which runs
		// on every handshake and refuses anything it does not accept.
		InsecureSkipVerify: true, //nolint:gosec // verification is done in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("msf: server sent no certificate")
			}
			leaf := cs.PeerCertificates[0]
			for _, c := range trusted {
				if leaf.Equal(c) {
					return nil
				}
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter})
			return err
		},
	}
}
