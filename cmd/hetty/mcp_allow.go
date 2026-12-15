package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// mcpAllowEnv also supplies allowed targets, for MCP clients that pass
// environment variables more easily than arguments.
const mcpAllowEnv = "HETTY_MCP_ALLOWED_TARGETS"

// targetAllowList is the set of hosts `hetty mcp` tools may contact. It is
// fixed when the server starts; no tool can change it. An AI agent may be
// steered by text in the pages it scans, so the user, not the agent, decides
// where Hetty is pointed.
//
// Entries:
//   - "example.com" allows exactly that host.
//   - "*.example.com" allows its subdomains (not example.com itself). For
//     recon_subdomains, which takes a bare domain, it also allows
//     "example.com", since enumerating its subdomains is what it covers.
//   - An IP address, or a CIDR range such as 10.0.0.0/24, allows targets
//     given as IP addresses in it. Host names are never resolved to match a
//     range; list them by name.
//
// Ports are not part of the match, the same as Hetty's crawl scope.
type targetAllowList struct {
	exact    map[string]bool
	suffixes []string // ".example.com" for "*.example.com"
	nets     []*net.IPNet
	entries  []string // as given, for messages
}

func parseTargetAllowList(spec string) (*targetAllowList, error) {
	a := &targetAllowList{exact: map[string]bool{}}
	for _, raw := range strings.Split(spec, ",") {
		e := strings.TrimSpace(raw)
		if e == "" {
			continue
		}
		if err := a.add(e); err != nil {
			return nil, fmt.Errorf("invalid --allowed-targets entry %q: %w", e, err)
		}
		a.entries = append(a.entries, e)
	}
	return a, nil
}

func (a *targetAllowList) add(e string) error {
	if _, n, err := net.ParseCIDR(e); err == nil {
		a.nets = append(a.nets, n)
		return nil
	}
	if strings.Contains(e, "://") {
		u, err := url.Parse(e)
		if err != nil || u.Hostname() == "" {
			return errors.New("not a host name")
		}
		e = u.Hostname()
	} else if h, _, err := net.SplitHostPort(e); err == nil {
		e = h
	}
	if strings.HasPrefix(e, "*.") {
		base := canonicalTargetHost(e[2:])
		if base == "" || strings.Contains(base, "*") {
			return errors.New("a wildcard must look like *.example.com")
		}
		a.suffixes = append(a.suffixes, "."+base)
		return nil
	}
	h := canonicalTargetHost(e)
	if h == "" || strings.ContainsAny(h, "*/?#@ ") {
		return errors.New("not a host name")
	}
	if ip := net.ParseIP(h); ip != nil {
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		a.nets = append(a.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		return nil
	}
	a.exact[h] = true
	return nil
}

func (a *targetAllowList) empty() bool {
	return len(a.exact) == 0 && len(a.suffixes) == 0 && len(a.nets) == 0
}

// Check refuses a target (a URL, or a bare host for recon_subdomains) that is
// not on the list.
func (a *targetAllowList) Check(target string) error {
	if a == nil || a.empty() {
		return fmt.Errorf("no targets are allowed. Ask the user to start hetty mcp with --allowed-targets "+
			"(or %s) listing the hosts they are authorised to test", mcpAllowEnv)
	}
	target = strings.TrimSpace(target)
	var host string
	bare := false
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil {
			return fmt.Errorf("invalid URL")
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "ws", "wss":
		default:
			return fmt.Errorf("only http, https, ws and wss URLs are allowed")
		}
		host = u.Hostname()
	} else {
		if target == "" || strings.ContainsAny(target, "/?#@ \t\\") {
			return fmt.Errorf("target must be a URL or a bare host name")
		}
		host = target
		if h, _, err := net.SplitHostPort(target); err == nil {
			host = h
		}
		bare = true
	}
	host = canonicalTargetHost(host)
	if host == "" {
		return fmt.Errorf("target has no host")
	}
	if a.allows(host, bare) {
		return nil
	}
	return fmt.Errorf("%s is not on the allowed targets list (%s); ask the user to add it if they are authorised to test it",
		host, strings.Join(a.entries, ", "))
}

func (a *targetAllowList) allows(host string, bare bool) bool {
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range a.nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	if a.exact[host] {
		return true
	}
	for _, s := range a.suffixes {
		if strings.HasSuffix(host, s) || (bare && host == s[1:]) {
			return true
		}
	}
	return false
}

// CheckRedirect holds redirects to the list, for tools whose HTTP clients
// follow them.
func (a *targetAllowList) CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if err := a.Check(req.URL.String()); err != nil {
		return fmt.Errorf("redirect refused: %w", err)
	}
	return nil
}

// Summary describes the list for the startup message.
func (a *targetAllowList) Summary() string {
	if a == nil || a.empty() {
		return "No targets are allowed, so every network tool will refuse. Use --allowed-targets."
	}
	list := append([]string(nil), a.entries...)
	sort.Strings(list)
	return "Allowed targets: " + strings.Join(list, ", ")
}

// canonicalTargetHost lower-cases a host, drops brackets and the DNS root dot,
// and writes IP addresses in their standard form.
func canonicalTargetHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]")), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}
