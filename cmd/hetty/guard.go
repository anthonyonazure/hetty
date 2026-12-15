package main

import (
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/gorilla/mux"
)

// The admin UI and API run on the same port as the proxy and can start scans,
// run external tools and change project data. A browser will happily send
// requests there on behalf of any website the user has open, so this file
// guards the admin routes against the two ways that happens:
//
//   - DNS rebinding: a hostile domain re-points itself at 127.0.0.1, so the
//     browser treats Hetty as part of that domain. The Host header still
//     carries the hostile name, so only known host names are accepted.
//   - Cross-site request forgery: a hostile page submits a form or fires a
//     simple fetch at Hetty. The browser marks these with an Origin header
//     naming the page, and can only send form-style bodies, so a foreign
//     Origin is refused and API writes must be JSON (which forces a CORS
//     preflight that Hetty never approves).
//
// Requests from non-browser clients (curl, the CLI, distributed workers) carry
// no Origin header and are unaffected apart from the JSON requirement.

// defaultAddr keeps Hetty reachable from this machine only unless the user
// asks for more with --addr.
const defaultAddr = "127.0.0.1:8080"

// oobPrefix is the out-of-band collaborator callback path. Callbacks come from
// arbitrary target servers with arbitrary Host headers and bodies, so the
// guard does not apply there.
const oobPrefix = "/oob/"

// proxyHost is the name the admin UI answers to when a browser that uses
// Hetty as its proxy visits http://hetty.proxy/.
const proxyHost = "hetty.proxy"

// adminGuard holds what the admin routes accept.
type adminGuard struct {
	// knownHosts are host names (lower case, no port) accepted in the Host
	// header, besides localhost, IP literals and hetty.proxy (see hostAllowed).
	knownHosts map[string]bool
	// extraOrigins are origins (scheme://host[:port], normalised) accepted in
	// the Origin header besides the request's own origin.
	extraOrigins map[string]bool
	// requireTLS (--tls) refuses plain-HTTP admin requests from other
	// machines, so the token and project data never cross the network in
	// clear. Requests from this machine may still use plain HTTP.
	requireTLS bool
}

// certName reports whether the admin interface may present a certificate for
// name: the names its Host check accepts, minus hetty.proxy (only ever
// reached through the proxy, which has its own certificates).
func (g *adminGuard) certName(name string) bool {
	name = normaliseHostname(name)
	return name != "" && (net.ParseIP(name) != nil || g.knownHosts[name])
}

// isLoopbackRemote reports whether a request came from this machine.
func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// newAdminGuard builds the guard. listenHost is the host part of --addr (may be
// empty for "all interfaces"); allowedOrigins is the --allowed-origins list.
func newAdminGuard(listenHost string, allowedOrigins []string) (*adminGuard, error) {
	// The machine's own host name is deliberately not trusted by default: on a
	// hostile network it can be answered by an attacker (mDNS, DNS search
	// domains) and then re-pointed at this machine. Add it with
	// --allowed-origins if you need it.
	g := &adminGuard{
		knownHosts:   map[string]bool{"localhost": true},
		extraOrigins: map[string]bool{},
	}
	if h := normaliseHostname(listenHost); h != "" {
		g.knownHosts[h] = true
	}
	for _, raw := range allowedOrigins {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		origin, host, err := parseOrigin(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid --allowed-origins entry %q: %w", raw, err)
		}
		g.extraOrigins[origin] = true
		g.knownHosts[host] = true
	}
	return g, nil
}

// Middleware applies the Host, Origin and content-type checks.
func (g *adminGuard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, oobPrefix) {
			next.ServeHTTP(w, r)
			return
		}
		// Refused before the token is looked at, and before any data is
		// served. The request itself already crossed the network in clear,
		// which is why the error points at https.
		if g.requireTLS && r.TLS == nil && !isLoopbackRemote(r.RemoteAddr) {
			http.Error(w, "Forbidden: from other machines, this Hetty serves its admin interface over HTTPS only "+
				"(it was started with --tls). Use https://"+r.Host+"/ instead.", http.StatusForbidden)
			return
		}
		// Other sites may not frame Hetty's pages (clickjacking): a framed
		// page's own requests would be same-origin and pass the checks below.
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'")
		if !g.hostAllowed(r) {
			http.Error(w, "Forbidden: unrecognised Host header. To reach Hetty under another name, "+
				"start it with --allowed-origins.", http.StatusForbidden)
			return
		}
		if !g.originAllowed(r) {
			http.Error(w, "Forbidden: cross-origin request refused.", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && !safeMethod(r.Method) && !isJSON(r.Header.Get("Content-Type")) {
			http.Error(w, "Unsupported Media Type: API requests that change data must use "+
				"Content-Type: application/json.", http.StatusUnsupportedMediaType)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostAllowed reports whether the request's Host header names this Hetty. IP
// literals are always fine: DNS rebinding needs a domain name, and a page that
// targets an IP directly is cross-origin, which the Origin check handles.
// hetty.proxy is accepted only on requests that arrived through the proxy
// (absolute-form request line), because a direct request naming it can only
// come from a resolver someone else controls.
func (g *adminGuard) hostAllowed(r *http.Request) bool {
	h := normaliseHostname(hostOnly(r.Host))
	if h == "" {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	if h == proxyHost {
		return strings.HasPrefix(strings.ToLower(r.RequestURI), "http://"+proxyHost+"/") ||
			strings.EqualFold(r.RequestURI, "http://"+proxyHost)
	}
	return g.knownHosts[h]
}

// originAllowed accepts a request with no Origin header (non-browser clients,
// and same-origin GETs), a same-origin request, or an origin listed in
// --allowed-origins. "null" (sandboxed frames, data: URLs) is refused.
func (g *adminGuard) originAllowed(r *http.Request) bool {
	raw := r.Header.Get("Origin")
	if raw == "" {
		return true
	}
	origin, _, err := parseOrigin(raw)
	if err != nil {
		return false
	}
	if g.extraOrigins[origin] {
		return true
	}
	u, _ := url.Parse(origin)
	return normaliseHostPort(u.Host, u.Scheme) == normaliseHostPort(r.Host, u.Scheme)
}

// parseOrigin validates an origin and returns it normalised (lower case, no
// default port, no path) together with its bare host name.
func parseOrigin(raw string) (origin, host string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", fmt.Errorf("origin must start with http:// or https://")
	}
	if u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("origin must be scheme://host[:port] with nothing after it")
	}
	return scheme + "://" + normaliseHostPort(u.Host, scheme), normaliseHostname(u.Hostname()), nil
}

// normaliseHostPort lower-cases host[:port] and drops the scheme's default port.
func normaliseHostPort(hostport, scheme string) string {
	hostport = strings.ToLower(strings.TrimSuffix(hostport, "."))
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	host = strings.TrimSuffix(host, ".")
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

// hostOnly strips any port from a Host header value.
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
}

func normaliseHostname(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func isJSON(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && mt == "application/json"
}

// isLoopbackHost reports whether a listen host only accepts connections from
// this machine.
func isLoopbackHost(h string) bool {
	h = normaliseHostname(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// checkExposure refuses to serve the admin UI and API on an address other
// machines can reach unless a token protects it. Anyone who can reach an
// unprotected Hetty can make it scan and run tools, and requests from other
// machines carry no Origin header for the guard to judge.
func checkExposure(listenHost, authToken string, allowNoAuth bool) error {
	if authToken != "" || allowNoAuth || isLoopbackHost(listenHost) {
		return nil
	}
	shown := listenHost
	if shown == "" {
		shown = "every interface"
	}
	return fmt.Errorf("refusing to listen on %s without --auth-token: other machines could drive Hetty's scanners "+
		"and tools. Set --auth-token, or pass --insecure-no-auth if you really want an open instance", shown)
}

// plaintextExposureWarning explains, for a network-reachable listener, that the
// admin UI, API and token travel unencrypted. Hetty serves plain HTTP, so the
// token only protects against people who cannot see the traffic.
func plaintextExposureWarning(listenHost, authToken string, tlsOn bool) string {
	if authToken == "" || isLoopbackHost(listenHost) || tlsOn {
		return ""
	}
	return "The admin UI and API are served over plain HTTP: the token and all project data can be read by " +
		"anyone who can see this network traffic. Start Hetty with --tls to serve them over HTTPS, reach it " +
		"through an SSH tunnel, or keep the default loopback address."
}

// msfInsecureWarning flags Metasploit RPC credentials sent to an address that
// is not on this machine either unencrypted (http://) or without certificate
// verification (--msf-insecure).
func msfInsecureWarning(msfURL string, insecure bool) string {
	if msfURL == "" {
		return ""
	}
	u, err := url.Parse(msfURL)
	if err != nil || isLoopbackHost(u.Hostname()) {
		return ""
	}
	if strings.EqualFold(u.Scheme, "http") {
		return fmt.Sprintf("The Metasploit RPC username and password are sent to %s over plain HTTP. Anyone on "+
			"the network path could read them; use an SSH tunnel to a loopback msfrpcd, or https with a trusted "+
			"certificate.", u.Host)
	}
	if !insecure {
		return ""
	}
	return fmt.Sprintf("The Metasploit RPC username and password are sent to %s without certificate verification "+
		"(--msf-insecure). Anyone on the network path could capture them; use an SSH tunnel to a loopback "+
		"msfrpcd, or drop --msf-insecure and pass msfrpcd's certificate with --msf-cert.", u.Host)
}

// splitList splits a comma-separated flag value.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// newAdminSubrouter returns the subrouter that serves Hetty's own UI and API
// (as opposed to proxied traffic), with the request guard and, when a token is
// set, the auth middleware installed. Every admin route is mounted on it.
func newAdminSubrouter(router *mux.Router, listenHost, listenPort string, guard *adminGuard, authToken string) *mux.Router {
	adminRouter := router.MatcherFunc(func(req *http.Request, match *mux.RouteMatch) bool {
		// Serve local admin routes when either:
		// - The `Host` is well-known, e.g. `hetty.proxy`, `localhost:[port]`
		//   or the listen addr `[host]:[port]`.
		// - The request is not for TLS proxying (e.g. no `CONNECT`) and not
		//   for proxying an external URL. E.g. Request-Line (RFC 7230, Section 3.1.1)
		//   has no scheme.
		// The machine's own host name is no longer special-cased: proxied
		// requests to other services on this machine go to the proxy.
		return req.Host == proxyHost ||
			req.Host == fmt.Sprintf("%v:%v", "localhost", listenPort) ||
			req.Host == fmt.Sprintf("%v:%v", listenHost, listenPort) ||
			req.Method != http.MethodConnect && !strings.HasPrefix(req.RequestURI, "http://")
	}).Subrouter().StrictSlash(true)

	adminRouter.Use(guard.Middleware)

	// Optional access control: when --auth-token is set, gate the admin UI and
	// API (not proxied traffic) behind HTTP Basic auth (password == token) or a
	// Bearer/X-Hetty-Token header. The pragmatic single-user alternative to RBAC
	// when Hetty is bound to a network-reachable address.
	// Collaborator callbacks come from target servers, which never hold the
	// token, so /oob/ is left out.
	if authToken != "" {
		auth := authMiddleware(authToken)
		adminRouter.Use(func(next http.Handler) http.Handler {
			guarded := auth(next)
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, oobPrefix) {
					next.ServeHTTP(w, r)
					return
				}
				guarded.ServeHTTP(w, r)
			})
		})
	}

	return adminRouter
}
