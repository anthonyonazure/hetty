package exttool

import (
	"context"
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
