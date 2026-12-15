package exttool

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Extra arguments typed into the External tools page (or saved in a workflow or
// monitor) are appended to a real command line. No shell is involved, but most
// of these tools have flags that are dangerous on their own: nmap --script and
// sqlmap --eval run code, -o style flags write files anywhere (enough to
// overwrite a shell start-up file), and others load plugins, templates, config
// files or run helper programs. So extra arguments are an allow-list: each tool
// lists the flags it accepts and what kind of value each takes. Anything else is
// refused, and a tool with no list accepts no extra arguments at all.

// ArgKind is the kind of value an allowed extra flag takes.
type ArgKind int

const (
	// Switch takes no value (-silent). Also used for bare words a tool expects,
	// such as dig's +short or hydra's service name.
	Switch ArgKind = iota
	// Number is a plain number (-rate 100).
	Number
	// Word is a short name or comma list (-severity high,critical): letters,
	// digits and . _ , : + * = -, no slashes, not starting with a dash.
	Word
	// ReadPath is a local file the tool only reads, such as a wordlist. Hidden
	// files and folders (any path part starting with a dot) are refused, which
	// keeps keys and credentials such as ~/.ssh and ~/.aws out of reach, and so
	// are the /proc, /dev and /sys pseudo-files (process environments hold API
	// keys).
	ReadPath
)

var (
	numberRe   = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,3})?$`)
	wordRe     = regexp.MustCompile(`^[A-Za-z0-9.][A-Za-z0-9._,:+*=-]{0,199}$`)
	readPathRe = regexp.MustCompile(`^[A-Za-z0-9_./~+@][A-Za-z0-9_./~+@:=,-]{0,511}$`)
)

type flagSet map[string]ArgKind

func flags(groups ...flagSet) flagSet {
	out := flagSet{}
	for _, g := range groups {
		for k, v := range g {
			out[k] = v
		}
	}
	return out
}

func of(kind ArgKind, names ...string) flagSet {
	out := flagSet{}
	for _, n := range names {
		out[n] = kind
	}
	return out
}

var (
	nmapFlags = flags(
		of(Switch, "-sV", "-sC", "-sS", "-sT", "-sU", "-sn", "-Pn", "-n", "-F", "-O", "-A", "-6",
			"-v", "-vv", "--open", "--reason", "-T0", "-T1", "-T2", "-T3", "-T4", "-T5"),
		of(Word, "-p", "--exclude-ports", "--host-timeout"),
		of(Number, "--top-ports", "--max-retries", "--min-rate", "--max-rate", "--version-intensity"),
	)
	trivyFlags = flags(
		of(Switch, "--ignore-unfixed", "-q", "--quiet", "--no-progress"),
		of(Word, "--severity", "-s", "--scanners", "--format", "-f", "--timeout"),
		of(Number, "--exit-code"),
	)
)

// extraFlags is the allow-list, by tool name. Tools not listed accept no extra
// arguments.
var extraFlags = map[string]flagSet{
	"nmap":      nmapFlags,
	"nmap-full": nmapFlags,
	"masscan": flags(
		of(Switch, "--banners"),
		of(Word, "-p", "--ports"),
		of(Number, "--rate", "--wait", "--retries"),
	),
	"nikto": flags(
		of(Switch, "-ssl", "-nossl", "-no404"),
		of(Word, "-Tuning", "-port", "-p", "-maxtime", "-Display"),
		of(Number, "-timeout"),
	),
	"whatweb": flags(
		of(Switch, "--no-errors", "-v", "-q"),
		of(Number, "-a", "--aggression"),
	),
	"wafw00f": of(Switch, "-a", "-v", "-r"),
	"wpscan": flags(
		of(Switch, "--random-user-agent", "--disable-tls-checks", "--force", "--stealthy"),
		of(Word, "-e", "--enumerate", "--api-token", "--plugins-detection", "--detection-mode"),
		of(Number, "-t", "--max-threads", "--throttle"),
	),
	"nuclei": flags(
		of(Switch, "-silent", "-nc", "-jsonl", "-j", "-stats"),
		of(Word, "-severity", "-s", "-tags", "-etags", "-id"),
		of(Number, "-rate-limit", "-rl", "-c", "-bulk-size", "-timeout", "-retries"),
	),
	"gobuster": flags(
		of(Switch, "-k", "-r", "-q", "-e", "-n", "--no-error", "--no-color"),
		of(Word, "-x", "-s", "-b", "--timeout", "--delay"),
		of(Number, "-t"),
		of(ReadPath, "-w"),
	),
	"feroxbuster": flags(
		of(Switch, "-k", "--insecure", "-q", "--quiet", "--silent", "-n", "--no-recursion",
			"--auto-tune", "-r", "--redirects"),
		of(Word, "-x", "-s", "-C", "-S", "--time-limit"),
		of(Number, "-t", "-d", "--depth", "--rate-limit"),
		of(ReadPath, "-w", "--wordlist"),
	),
	"ffuf": flags(
		of(Switch, "-recursion", "-ac", "-s", "-c"),
		of(Word, "-mc", "-ms", "-mw", "-ml", "-fc", "-fs", "-fw", "-fl", "-e", "-X"),
		of(Number, "-t", "-rate", "-recursion-depth", "-timeout", "-maxtime"),
		of(ReadPath, "-w"),
	),
	"dirsearch": flags(
		of(Switch, "-r", "-q", "--random-agent"),
		of(Word, "-e", "-i", "-x"),
		of(Number, "-t", "-R", "--delay", "--max-rate"),
		of(ReadPath, "-w"),
	),
	"subfinder": flags(
		of(Switch, "-silent", "-all", "-recursive", "-nW"),
		of(Word, "-s", "-es"),
		of(Number, "-t", "-timeout", "-max-time", "-rl"),
	),
	"amass": flags(
		of(Switch, "-brute", "-nocolor", "-silent", "-active"),
		of(Number, "-timeout", "-max-dns-queries"),
	),
	"sublist3r":    flags(of(Switch, "-v"), of(Number, "-t")),
	"theharvester": of(Number, "-l"),
	"assetfinder":  of(Switch, "--subs-only"),
	"sslscan": of(Switch, "--no-colour", "--show-certificate", "--no-fallback",
		"--no-renegotiation", "--ipv4", "--ipv6"),
	"testssl": of(Switch, "--fast", "--quiet", "-p", "--protocols", "-e", "--each-cipher", "-E",
		"--cipher-per-proto", "-S", "--server-defaults", "-P", "--server-preference",
		"-U", "--vulnerable", "-s", "--std", "--sneaky"),
	"dnsrecon": flags(
		of(Word, "-t", "-n"),
		of(Number, "--threads", "--lifetime"),
		of(ReadPath, "-D"),
	),
	"dig": of(Switch, "+short", "+trace", "+noall", "+answer", "+dnssec", "+tcp", "-4", "-6",
		"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV", "CAA", "PTR", "ANY"),
	"whois": of(Word, "-h"),
	"hydra": flags(
		of(Switch, "-f", "-F", "-V", "-v", "-u", "-I",
			"ssh", "ftp", "ftps", "telnet", "smb", "rdp", "mysql", "postgres", "mssql", "vnc",
			"pop3", "imap", "smtp", "redis", "snmp", "http-get", "https-get", "http-head", "https-head"),
		of(Word, "-l", "-p", "-e"),
		of(Number, "-t", "-s"),
		of(ReadPath, "-L", "-P"),
	),
	"sqlmap": flags(
		of(Switch, "--batch", "--random-agent", "--dbs", "--tables", "--current-user", "--current-db",
			"--banner", "--forms", "--smart", "--fresh-queries"),
		of(Word, "--technique", "--dbms", "-p"),
		of(Number, "--level", "--risk", "--threads", "--crawl", "-v", "--time-sec", "--timeout", "--retries"),
	),
	"searchsploit": of(Switch, "-w", "-t", "-j", "-e"),
	"httpx": flags(
		of(Switch, "-silent", "-title", "-tech-detect", "-td", "-status-code", "-sc", "-content-length",
			"-cl", "-web-server", "-server", "-ip", "-cdn", "-follow-redirects", "-fr", "-location",
			"-nc", "-no-color", "-j", "-json"),
		of(Word, "-ports", "-p", "-mc", "-fc"),
		of(Number, "-threads", "-t", "-rate-limit", "-rl", "-timeout", "-retries"),
	),
	"naabu": flags(
		of(Switch, "-Pn", "-silent", "-nc", "-json"),
		of(Word, "-p", "-top-ports", "-tp", "-exclude-ports", "-ep"),
		of(Number, "-rate", "-c", "-retries", "-timeout"),
	),
	"dnsx": flags(
		of(Switch, "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-ptr", "-soa", "-resp",
			"-resp-only", "-ro", "-silent", "-nc"),
		of(Word, "-r"),
		of(Number, "-t", "-rl", "-retry"),
		of(ReadPath, "-w"),
	),
	"katana": flags(
		of(Switch, "-jc", "-silent", "-nc"),
		of(Word, "-kf"),
		of(Number, "-d", "-depth", "-c", "-rl", "-timeout"),
	),
	"tlsx": flags(
		of(Switch, "-san", "-cn", "-so", "-tv", "-cipher", "-expired", "-self-signed", "-silent", "-nc", "-j"),
		of(Word, "-p"),
		of(Number, "-c", "-timeout"),
	),
	"gau": flags(
		of(Switch, "--subs"),
		of(Word, "--providers", "--blacklist"),
		of(Number, "--threads"),
	),
	"gospider": flags(
		of(Switch, "--subs", "--sitemap", "--robots", "-q", "--quiet"),
		of(Number, "-d", "--depth", "-c", "--concurrent", "-t", "--threads"),
	),
	"hakrawler": flags(
		of(Switch, "-subs", "-u", "-insecure"),
		of(Number, "-d", "-t"),
	),
	"dalfox": flags(
		of(Switch, "--silence", "--skip-bav", "--skip-mining-all"),
		of(Number, "-w", "--worker", "--delay", "--timeout"),
	),
	"arjun": flags(
		of(Switch, "--stable"),
		of(Word, "-m"),
		of(Number, "-t", "-d"),
		of(ReadPath, "-w"),
	),
	"crlfuzz": flags(of(Switch, "-s", "--silent"), of(Number, "-c", "--concurrent")),
	"subzy": flags(
		of(Switch, "--hide_fails", "--https", "--verify_ssl"),
		of(Number, "--concurrency", "--timeout"),
	),
	"gitleaks":   flags(of(Switch, "--no-banner", "--redact", "-v", "--verbose"), of(Word, "--log-level")),
	"trufflehog": flags(of(Switch, "--only-verified", "--no-update", "--json", "--no-verification"), of(Number, "--concurrency")),
	"puredns": flags(
		of(Switch, "-q", "--quiet"),
		of(Number, "--rate-limit"),
		of(ReadPath, "-r", "--resolvers"),
	),
	"shuffledns": flags(
		of(Switch, "-silent"),
		of(Number, "-t"),
		of(ReadPath, "-r", "-w"),
	),
	"uncover":      flags(of(Word, "-e"), of(Number, "-l")),
	"gotator":      flags(of(Switch, "-silent"), of(Number, "-depth")),
	"mapcidr":      of(Switch, "-silent"),
	"trivy-image":  trivyFlags,
	"trivy-fs":     trivyFlags,
	"trivy-repo":   trivyFlags,
	"trivy-config": trivyFlags,
}

// AllowedExtra returns the extra flags toolName accepts, sorted.
func AllowedExtra(toolName string) []string {
	set := extraFlags[toolName]
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ParseExtra splits extra on whitespace and checks every argument against the
// tool's allow-list, returning the arguments to append.
func ParseExtra(toolName, extra string) ([]string, error) {
	toks := strings.Fields(extra)
	if len(toks) == 0 {
		return nil, nil
	}
	set, ok := extraFlags[toolName]
	if !ok || len(set) == 0 {
		return nil, fmt.Errorf("exttool: %s does not accept extra arguments", toolName)
	}
	for i := 0; i < len(toks); i++ {
		tok := toks[i]
		if kind, ok := set[tok]; ok {
			if kind == Switch {
				continue
			}
			if i+1 >= len(toks) {
				return nil, fmt.Errorf("exttool: %s needs a value", tok)
			}
			if err := checkValue(tok, kind, toks[i+1]); err != nil {
				return nil, err
			}
			i++
			continue
		}
		// --flag=value form.
		if name, val, found := strings.Cut(tok, "="); found && strings.HasPrefix(name, "-") {
			if kind, ok := set[name]; ok && kind != Switch {
				if err := checkValue(name, kind, val); err != nil {
					return nil, err
				}
				continue
			}
		}
		return nil, fmt.Errorf("exttool: %q is not an allowed extra argument for %s (allowed: %s)",
			tok, toolName, strings.Join(AllowedExtra(toolName), " "))
	}
	return toks, nil
}

func checkValue(flag string, kind ArgKind, v string) error {
	var ok bool
	switch kind {
	case Number:
		ok = numberRe.MatchString(v)
	case Word:
		ok = wordRe.MatchString(v)
	case ReadPath:
		ok = readPathRe.MatchString(v) && !hasHiddenPart(v) && !isPseudoFile(v)
	}
	if !ok {
		return fmt.Errorf("exttool: %q is not an allowed value for %s", v, flag)
	}
	return nil
}

// hasHiddenPart reports whether any part of a path starts with a dot, other
// than "." and "..".
func hasHiddenPart(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." {
			return true
		}
	}
	return false
}

// isPseudoFile reports whether p points into /proc, /dev or /sys.
func isPseudoFile(p string) bool {
	for _, root := range []string{"/proc", "/dev", "/sys"} {
		if p == root || strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	return false
}

// CheckTarget refuses targets a tool would read as an option rather than as a
// target, and anything containing control characters.
func CheckTarget(target string) error {
	t := strings.TrimSpace(target)
	if strings.HasPrefix(t, "-") {
		return fmt.Errorf("exttool: a target cannot start with '-'")
	}
	for _, r := range target {
		if unicode.IsControl(r) {
			return fmt.Errorf("exttool: the target contains a control character")
		}
	}
	return nil
}
