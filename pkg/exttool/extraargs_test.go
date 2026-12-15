package exttool

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Flags that run code, load code or config, or write files somewhere. None of
// them may ever appear on any tool's allow-list.
var neverAllowed = []string{
	"-o", "-oN", "-oX", "-oG", "-oA", "-oJ", "-oL", "-oS", "--output", "--output-dir", "-od",
	"--script", "--script-args", "--script-args-file", "--datadir", "-iL", "--resume",
	"--os-shell", "--os-cmd", "--os-pwn", "--os-bof", "--file-read", "--file-write", "--file-dest",
	"--eval", "--tamper", "--sql-shell", "--sql-query", "-r", "--tmp-path", "--msf-path",
	"-input-cmd", "-nmap-cli", "--found-action", "--custom-plugin", "--plugins", "--openssl",
	"-massdns", "--module-dir", "--template", "-templates", "-code", "-config",
	"--config", "--logfile", "--jsonfile", "--htmlfile", "--csvfile", "--outfile", "--report-path",
	"--debug-log", "-debug-log", "-store-response", "-srd", "-sr", "--write", "--xml",
}

// Tools whose -r means "write" or "request file" rather than something harmless.
var rIsDangerous = map[string]bool{"sqlmap": true}

func TestAllowListNeverContainsDangerousFlags(t *testing.T) {
	for tool, set := range extraFlags {
		for _, f := range neverAllowed {
			if f == "-r" && !rIsDangerous[tool] {
				continue
			}
			if _, ok := set[f]; ok {
				t.Errorf("%s allows %s, which can run code or write files", tool, f)
			}
		}
	}
}

func TestAllowListNamesRealTools(t *testing.T) {
	c := DefaultCatalog()
	for tool := range extraFlags {
		if _, ok := c.Get(tool); !ok {
			t.Errorf("allow-list entry %q does not match a catalog tool", tool)
		}
	}
}

func TestParseExtraRefusesDangerousFlags(t *testing.T) {
	cases := []struct{ tool, extra string }{
		{"nmap", "--script /tmp/x.nse"},
		{"nmap", "--script=/tmp/x.nse"},
		{"nmap", "-oN /tmp/out"},
		{"nmap", "-iL /tmp/hosts"},
		{"nmap-full", "--datadir /tmp"},
		{"sqlmap", "--os-shell"},
		{"sqlmap", "--os-cmd id"},
		{"sqlmap", "--eval import os"},
		{"sqlmap", "--tamper /tmp/t.py"},
		{"sqlmap", "--file-write /tmp/x --file-dest /var/www/x"},
		{"ffuf", "-input-cmd id"},
		{"ffuf", "-w list.txt -o /tmp/out"},
		{"naabu", "-nmap-cli nmap"},
		{"dalfox", "--found-action id"},
		{"nuclei", "-t /tmp/template.yaml"},
		{"nuclei", "-code"},
		{"whatweb", "--custom-plugin x"},
		{"testssl", "--openssl /tmp/openssl"},
		{"shuffledns", "-massdns /tmp/x"},
		{"trivy-fs", "--module-dir /tmp"},
		{"hydra", "-o /tmp/creds"},
		{"rustscan", "-- -sC"},
		{"notify", "-data /etc/passwd"},
	}
	for _, c := range cases {
		if got, err := ParseExtra(c.tool, c.extra); err == nil {
			t.Errorf("ParseExtra(%s, %q) accepted %v", c.tool, c.extra, got)
		}
	}
}

func TestParseExtraChecksValues(t *testing.T) {
	cases := []struct{ tool, extra string }{
		{"nmap", "-p -oN"},           // a value that is really a flag
		{"nmap", "-p 80;id"},         // characters no port list needs
		{"nmap", "--top-ports ten"},  // not a number
		{"nmap", "-p"},               // missing value
		{"ffuf", "-w ~/.ssh/id_rsa"}, // hidden folder
		{"ffuf", "-w /Users/x/.aws/credentials"},
		{"ffuf", "-w ../.env"},            // hidden file
		{"ffuf", "-w /proc/self/environ"}, // process environment
		{"ffuf", "-w /dev/stdin"},
		{"gobuster", "-x php/../x"}, // slashes are not part of a word
		{"ffuf", "-mc=-oN"},
	}
	for _, c := range cases {
		if got, err := ParseExtra(c.tool, c.extra); err == nil {
			t.Errorf("ParseExtra(%s, %q) accepted %v", c.tool, c.extra, got)
		}
	}
}

func TestParseExtraAcceptsListedFlags(t *testing.T) {
	cases := []struct {
		tool, extra string
		want        int
	}{
		{"nmap", "-p 80,443,8000-8100 -Pn -T4 --top-ports 100", 6},
		{"nmap", "--host-timeout=30s", 1},
		{"ffuf", "-w /usr/share/wordlists/common.txt:FUZZ -mc 200,301 -t 40", 6},
		{"gobuster", "-w wordlists/raft-small.txt -x php,html -k", 5},
		{"nuclei", "-severity high,critical -tags cve -rl 50", 6},
		{"dig", "+short MX", 2},
		{"hydra", "-l admin -P lists/passwords.txt -t 4 ssh", 7},
		{"sqlmap", "--level 3 --risk 2 --dbs --batch", 6},
		{"nmap", "", 0},
		{"notify", "   ", 0},
	}
	for _, c := range cases {
		got, err := ParseExtra(c.tool, c.extra)
		if err != nil {
			t.Errorf("ParseExtra(%s, %q): %v", c.tool, c.extra, err)
			continue
		}
		if len(got) != c.want {
			t.Errorf("ParseExtra(%s, %q) = %v, want %d args", c.tool, c.extra, got, c.want)
		}
	}
}

func TestToolsWithoutListAcceptNoExtras(t *testing.T) {
	for _, tool := range []string{"notify", "rustscan", "osmedeus", "jaeles", "interactsh-client"} {
		if _, err := ParseExtra(tool, "-v"); err == nil {
			t.Errorf("%s accepted an extra argument without an allow-list", tool)
		}
	}
}

func TestCheckTarget(t *testing.T) {
	for _, bad := range []string{"--script=/tmp/x.nse", "-iL/etc/hosts", " -oN out", "host\nname", "a\x00b"} {
		if err := CheckTarget(bad); err == nil {
			t.Errorf("CheckTarget(%q) accepted it", bad)
		}
	}
	for _, good := range []string{"example.com", "https://example.com/?q=-1", "10.0.0.0/24", "apache 2.4", ""} {
		if err := CheckTarget(good); err != nil {
			t.Errorf("CheckTarget(%q): %v", good, err)
		}
	}
}

// The runner itself must apply the checks, for both the background and the
// inline (workflow and monitor) paths, before anything is executed.
func TestRunnerRefusesBeforeRunning(t *testing.T) {
	cat := &Catalog{tools: []Tool{
		{Name: "goversion", Binary: "go", Category: "info", Args: []string{"version"}},
		{Name: "echo-target", Binary: "go", NeedsTarget: true, Args: []string{"{target}"}},
	}}
	r := NewRunner(cat, 30*time.Second)

	if _, err := r.Start(context.Background(), "goversion", "", "-o /tmp/x"); err == nil {
		t.Fatal("Start ran a tool with a refused extra argument")
	}
	if _, err := r.RunSync(context.Background(), "goversion", "", "-o /tmp/x"); err == nil {
		t.Fatal("RunSync ran a tool with a refused extra argument")
	}
	if _, err := r.Start(context.Background(), "echo-target", "-oN /tmp/x", ""); err == nil {
		t.Fatal("Start ran a tool whose target reads as a flag")
	}
	if _, err := r.RunSync(context.Background(), "echo-target", "--script=x", ""); err == nil {
		t.Fatal("RunSync ran a tool whose target reads as a flag")
	}
	if len(r.Jobs()) != 0 {
		t.Fatalf("refused requests still created jobs: %d", len(r.Jobs()))
	}
}

func TestListShowsAllowedExtras(t *testing.T) {
	for _, info := range DefaultCatalog().List() {
		if info.Name == "nmap" {
			if !strings.Contains(strings.Join(info.AllowedExtra, " "), "--top-ports") {
				t.Fatalf("nmap AllowedExtra = %v", info.AllowedExtra)
			}
			return
		}
	}
	t.Fatal("nmap not listed")
}

func TestReadPathIsJudgedByWhereItPoints(t *testing.T) {
	for _, v := range []string{
		"//proc/self/environ", "/./proc/self/environ", "/tmp/../proc/1/cmdline",
		"/var/run/secrets/kubernetes.io/serviceaccount/token", "/etc/ssl/private/key.pem",
		"wordlists/../.env", "/Users/x/./.ssh/id_rsa",
	} {
		if got, err := ParseExtra("ffuf", "-w "+v); err == nil {
			t.Errorf("ffuf -w %q accepted: %v", v, got)
		}
	}
	// A symlink to a hidden file is judged by its destination.
	dir := t.TempDir()
	secret := filepath.Join(dir, ".secrets")
	if err := os.WriteFile(secret, []byte("k=v\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "wordlist.txt")
	if err := os.Symlink(secret, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if got, err := ParseExtra("ffuf", "-w "+link); err == nil {
		t.Errorf("symlink to a hidden file accepted: %v", got)
	}
	if got, err := ParseExtra("ffuf", "-w "+link+":FUZZ"); err == nil {
		t.Errorf("symlink to a hidden file with a keyword suffix accepted: %v", got)
	}
	// An ordinary wordlist next to it is fine.
	plain := filepath.Join(dir, "common.txt")
	if err := os.WriteFile(plain, []byte("admin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseExtra("ffuf", "-w "+plain+":FUZZ"); err != nil {
		t.Errorf("plain wordlist refused: %v", err)
	}
}

func TestPathTargetsGetPathChecks(t *testing.T) {
	r := NewRunner(DefaultCatalog(), time.Minute)
	for _, tool := range []string{"gitleaks", "trufflehog", "trivy-fs", "trivy-config", "dnsgen"} {
		for _, target := range []string{"/Users/x/.aws", "/proc/self/environ", "//proc/1/environ", "/home/u/project/.git/config"} {
			if _, err := r.Start(context.Background(), tool, target, ""); err == nil || !errors.Is(err, ErrRefused) {
				t.Errorf("%s with target %q: err = %v, want a refusal", tool, target, err)
			}
		}
	}
	// A normal project folder passes the target check (the tool may simply not
	// be installed here, which is a different error).
	if _, err := r.Start(context.Background(), "gitleaks", "/home/u/project", ""); errors.Is(err, ErrRefused) {
		t.Errorf("gitleaks on a project folder refused: %v", err)
	}
}

func TestGitleaksRedacts(t *testing.T) {
	tool, _ := DefaultCatalog().Get("gitleaks")
	if !strings.Contains(strings.Join(tool.Args, " "), "--redact") {
		t.Fatalf("gitleaks args %v do not redact secrets", tool.Args)
	}
}

func TestExtensionsAndWords(t *testing.T) {
	if _, err := ParseExtra("ffuf", "-e .php,.bak,html"); err != nil {
		t.Errorf("extensions refused: %v", err)
	}
	for _, extra := range []string{"-e .env/x", "-e ../a", "-severity .env"} {
		tool := "ffuf"
		if strings.HasPrefix(extra, "-severity") {
			tool = "nuclei"
		}
		if got, err := ParseExtra(tool, extra); err == nil {
			t.Errorf("ParseExtra(%s, %q) accepted %v", tool, extra, got)
		}
	}
}

func TestExtraFirstOrdering(t *testing.T) {
	tool, _ := DefaultCatalog().Get("testssl")
	got, err := buildArgs(tool, "example.com", "--fast")
	if err != nil {
		t.Fatal(err)
	}
	if got[len(got)-1] != "example.com" {
		t.Fatalf("testssl args %v: the target must come last", got)
	}
}

func TestValidate(t *testing.T) {
	c := DefaultCatalog()
	if err := c.Validate("nmap", "", "-Pn"); err != nil {
		t.Errorf("valid call refused: %v", err)
	}
	if err := c.Validate("nmap", "", "--script x"); !errors.Is(err, ErrRefused) {
		t.Errorf("bad extra: err = %v, want a refusal", err)
	}
	if err := c.Validate("nmap", "-iL/tmp/x", ""); !errors.Is(err, ErrRefused) {
		t.Errorf("bad target: err = %v, want a refusal", err)
	}
	if err := c.Validate("no-such-tool", "", ""); err == nil {
		t.Error("unknown tool accepted")
	}
}

// Any tool given an existing local file or folder as its target gets the path
// checks, not only the tools marked as path-driven.
func TestExistingLocalTargetsGetPathChecks(t *testing.T) {
	dir := t.TempDir()
	hidden := filepath.Join(dir, ".aws")
	if err := os.Mkdir(hidden, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"trivy-repo", "httpx", "cdncheck", "nuclei"} {
		tl, _ := DefaultCatalog().Get(tool)
		if _, err := buildArgs(tl, hidden, ""); !errors.Is(err, ErrRefused) {
			t.Errorf("%s with target %s: err = %v, want a refusal", tool, hidden, err)
		}
		if _, err := buildArgs(tl, "/etc", ""); !errors.Is(err, ErrRefused) {
			t.Errorf("%s with target /etc: err = %v, want a refusal", tool, err)
		}
	}
	// Host names, URLs and CIDR ranges are not local paths.
	tl, _ := DefaultCatalog().Get("httpx")
	for _, target := range []string{"example.com", "https://example.com/.git/config", "10.0.0.0/24"} {
		if _, err := buildArgs(tl, target, ""); err != nil {
			t.Errorf("httpx with target %q: %v", target, err)
		}
	}
}

func TestReadPathEveryColonPrefixAndSymlinkedParents(t *testing.T) {
	dir := t.TempDir()
	hidden := filepath.Join(dir, ".hidden")
	if err := os.Mkdir(hidden, 0o700); err != nil {
		t.Fatal(err)
	}
	lnk := filepath.Join(dir, "lnk")
	if err := os.Symlink(hidden, lnk); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	for _, v := range []string{
		lnk + "/known_hosts:FUZZ:X", // ffuf reads up to the first colon
		lnk + "/not-there-yet.txt",  // symlinked parent, file does not exist
		"/etc/passwd:A:B",
	} {
		if got, err := ParseExtra("ffuf", "-w "+v); err == nil {
			t.Errorf("ffuf -w %q accepted: %v", v, got)
		}
	}
}

func TestSensitiveLocations(t *testing.T) {
	if !isSensitive("/run/secrets/token") || isSensitive("/run/media/usb/list.txt") {
		t.Error("/run handling wrong: secrets must be refused, removable media allowed")
	}
	if home, err := os.UserHomeDir(); err == nil {
		if !isSensitive(filepath.Join(home, "Library/Keychains/login.keychain-db")) {
			t.Error("macOS keychain folder not refused")
		}
	}
	if runtime.GOOS == "darwin" && !isSensitive("/PRIVATE/ETC/hosts") {
		t.Error("case-insensitive spelling of /private/etc not refused on macOS")
	}
}

func TestTargetListsAndFileURLs(t *testing.T) {
	dir := t.TempDir()
	hidden := filepath.Join(dir, ".secret")
	if err := os.WriteFile(hidden, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ tool, target string }{
		{"rustscan", "127.0.0.1," + hidden},
		{"trivy-repo", "file://" + hidden},
		{"trivy-repo", "file:///etc"},
	} {
		tl, _ := DefaultCatalog().Get(c.tool)
		if _, err := buildArgs(tl, c.target, ""); !errors.Is(err, ErrRefused) {
			t.Errorf("%s with target %q: err = %v, want a refusal", c.tool, c.target, err)
		}
	}
}

func TestScannersRefuseWholeDiskAndHome(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home folder")
	}
	targets := []string{"/", home, filepath.Dir(home)}
	for _, tool := range []string{"trufflehog", "gitleaks", "trivy-fs"} {
		tl, _ := DefaultCatalog().Get(tool)
		for _, target := range targets {
			if _, err := buildArgs(tl, target, ""); !errors.Is(err, ErrRefused) {
				t.Errorf("%s with target %q: err = %v, want a refusal", tool, target, err)
			}
		}
	}
	// A project folder is fine.
	tl, _ := DefaultCatalog().Get("trufflehog")
	if _, err := buildArgs(tl, t.TempDir(), ""); err != nil {
		t.Errorf("trufflehog on a project folder: %v", err)
	}
}

func TestMultiPartExtensions(t *testing.T) {
	if _, err := ParseExtra("gobuster", "-x tar.gz,php,.bak"); err != nil {
		t.Errorf("multi-part extensions refused: %v", err)
	}
}

// Relative paths are judged against Hetty's working folder: a bare file name
// inside a hidden folder is still a hidden file.
func TestRelativePathsAreJudgedFromTheWorkingFolder(t *testing.T) {
	hidden := filepath.Join(t.TempDir(), ".config")
	if err := os.Mkdir(hidden, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hidden, "list.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(hidden)
	if got, err := ParseExtra("ffuf", "-w list.txt"); err == nil {
		t.Errorf("relative file in a hidden working folder accepted: %v", got)
	}
}
