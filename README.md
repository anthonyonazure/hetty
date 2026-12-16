<img src="https://user-images.githubusercontent.com/983924/156430531-6193e187-7400-436b-81c6-f86862783ea5.svg#gh-light-mode-only" width="240" alt="Hetty"/>
<img src="https://user-images.githubusercontent.com/983924/156430660-9d5bd555-dcfd-47e2-ba70-54294c20c1b4.svg#gh-dark-mode-only" width="240" alt="Hetty"/>

[![License: MIT](https://img.shields.io/badge/license-MIT-25ae8f)](LICENSE)
[![Upstream: dstotijn/hetty](https://img.shields.io/badge/upstream-dstotijn%2Fhetty-25ae8f)](https://github.com/dstotijn/hetty)
[![Upstream docs](https://img.shields.io/badge/docs-hetty.xyz-25ae8f)](https://hetty.xyz/docs)

> [!IMPORTANT]
> **This is a fork of [Hetty](https://github.com/dstotijn/hetty), created by
> [David Stotijn](https://github.com/dstotijn).** The proxy, request log,
> intercept, sender, scope and project features, the admin interface they live
> in, and the Hetty name and logo are his work and the work of the upstream
> contributors. This fork, maintained by
> [@anthonyonazure](https://github.com/anthonyonazure), adds the tooling
> described under [Added in this fork](#added-in-this-fork). It is released
> under the same [MIT licence](LICENSE), unchanged. If the core is useful to
> you, please [sponsor the original author](https://github.com/sponsors/dstotijn).

# Hetty (extended fork)

Hetty is an open source HTTP toolkit for security testing. It sits between your
browser and the web application you are testing, so every request and response
passes through it: you can read the traffic, pause and edit it, replay it, and
keep each engagement in its own project. This fork keeps that proxy core and
adds the tools you would otherwise open next: an active and passive
vulnerability scanner, an Intruder style fuzzer, recon and attack surface
sweeps, a headless mode that can fail a CI build, and an MCP server so an AI
agent can drive the scanner. It all ships as one self-hosted Go binary with a
web interface and a local database file, with no licence key and no cloud
account.

![Hetty proxy logs, showing requests captured from a local demo app and the selected request and response](docs/images/proxy-logs.png)
<sub>Proxy logs (upstream Hetty feature): every request that passed through the proxy, searchable, with the full request and response. Captured from a local demo app.</sub>

![Hetty scanner, listing a high severity reflected XSS finding and several passive findings](docs/images/scanner.png)
<sub>Scanner (added in this fork): an active check found the reflected XSS planted in the demo app, and passive checks flagged headers and cookies seen in proxied traffic.</sub>

## Who it is for

- **Bug bounty hunters and penetration testers** who want one free, self-hosted
  tool for the loop from discovery to finding to report, and who are happy to
  build from source.
- **Developers and security engineers** who want a scriptable proxy plus a
  scanner they can run in CI against their own staging sites.
- **People building AI assisted security workflows** who want an MCP server in
  front of a scanner and recon engine.
- **Learners.** The in-app **Guide** page explains each tool, how to read its
  results, and how to chain tools together.

It is not yet a fit for teams that need a released, supported product. See
[Status](#status) and [Limits](#limits).

## Status

| | |
| --- | --- |
| **Upstream Hetty** | Last release [v0.7.0](https://github.com/dstotijn/hetty/releases/tag/v0.7.0) on 29 March 2022. A few maintenance commits followed in January 2025 (including the switch from BadgerDB to bbolt), and nothing since apart from a documentation typo fix. The repository is not archived, but it is not under active development. |
| **This fork** | Built on upstream `main` as of 13 January 2025 ([52c83a1](https://github.com/dstotijn/hetty/commit/52c83a1)), with 45 commits on top made in June and July 2026. No tagged releases or prebuilt binaries yet. |
| **Tests** | `go test ./...` passes (54 packages with tests). Every package the fork adds has unit tests. |
| **Verified end to end** | On macOS 27 (Apple silicon), December 2026: build from source, first run, project creation, proxy logging, the scanner (active and passive), `hetty scan` with `--fail-on`, and `hetty mcp`. Other features are covered by unit tests but were not exercised end to end for this README. |

## Features

### From upstream Hetty

These are David Stotijn's features, kept as they were (apart from the dependency
upgrades listed further down).

- **Intercepting proxy** for HTTP and HTTPS (machine in the middle, with its own
  root certificate), and a **request log** with a filter language for searching
  by method, URL, headers, body and status.
- **Intercept**: pause requests and responses, edit them, then forward or drop
  them.
- **Sender**: build, edit and replay requests, including requests copied from
  the log.
- **Scope** rules to keep the log focused on your targets.
- **Projects**: each engagement gets its own traffic history and settings in the
  database.
- **Certificate tooling**: `hetty cert install` and `hetty cert uninstall` add or
  remove Hetty's root certificate from the system (and optionally Firefox and
  Java) trust stores, and `--chrome` launches Chrome already pointed at the
  proxy.

### Added in this fork

Everything here is reachable from the web interface and from a JSON REST API
served next to the upstream GraphQL API. Tool state (site map, auth profiles,
workspaces, schedules and so on) is saved to the project database every 15
seconds and on shutdown.

**Manual testing**

- **Scanner** with 9 active checks (reflected XSS, error based SQL injection,
  time based command injection, path traversal, open redirect, template
  injection, CRLF injection, host header injection, and out of band blind
  detection) and 11 passive checks (security headers, cookie flags, banners,
  verbose errors, directory listings, leaked secrets, endpoints in JavaScript,
  CORS, cleartext forms, cacheable authenticated responses, GraphQL
  introspection). Passive checks run on all proxied traffic. Findings export as
  HTML or Markdown.
- **Intruder** style fuzzer (sniper, battering ram, pitchfork, cluster bomb) with
  payload processors and response matching.
- **Decoder**, **Comparer** and **Sequencer** (token randomness).
- **Match and replace** rules, **login macros**, named **auth profiles**, and an
  **authorization tester** that replays a request as other users to spot broken
  access control.
- **JWT editor**, **parameter miner**, **GraphQL introspection**, a timing based
  **request smuggling probe**, **WebSocket history and repeater**, and **CSRF and
  clickjacking proof of concept** generators.
- **Collaborator** for out of band detection over HTTP, and over DNS if you
  delegate a domain to it.
- **Site map**, request **annotations**, **content discovery** with bundled
  wordlists, and a **spider**. A JavaScript rendering crawler and screenshots
  are available when Chrome is installed.
- **Templated scanner** that reads a subset of the nuclei template format
  (status, word and regex matchers). It ships with 5 templates and loads more
  from `~/.hetty/templates`.
- **JavaScript extensions** with request and response hooks, custom scan checks
  and custom actions. See [`examples/extensions`](examples/extensions/).

**Recon and attack surface**

- Subdomain discovery from Certificate Transparency logs (crt.sh), technology
  fingerprinting, a TCP port scanner with banner grabbing, TLS analysis, WAF
  detection, offline matching of service versions against known
  vulnerabilities, and Shodan lookups (needs a Shodan API key).
- **Attack surface sweeps** that chain those engines over a saved workspace, in
  four modes: `recon`, `web`, `full` and `nuke`. Only `nuke` attempts
  exploitation, and only through a Metasploit RPC server you run yourself and
  only with an explicit opt-in.
- **Asset graph and dashboard** that collect the hosts, services, URLs and
  findings those sweeps, monitors and workflows discover.
- **Monitoring** schedules that rerun a probe, compare the result with the last
  run, and post changes to a Slack compatible webhook.
- **Workflows** (5 built-in chains, plus your own) and **distributed scanning**
  that spreads a target list across other Hetty instances.
- **External tools** page that runs 69 well known command line tools (nmap,
  nuclei, ffuf, sqlmap, subfinder and others) when they are installed, and
  streams their output into the browser. Extra arguments are limited to each
  tool's listed flags (see [Security model](#security-model)).
- **Save destinations** for reports and snapshots: a local folder, a network
  share, S3 compatible storage, Azure Blob Storage, Google Drive or Box.

**Automation and AI**

- **`hetty scan`**: a headless scan for CI that writes a Markdown, HTML or JSON
  report and exits with code 2 when a finding meets the severity you set.
- **`hetty sweep`**: a headless attack surface sweep.
- **`hetty mcp`**: a [Model Context Protocol](https://modelcontextprotocol.io)
  server over stdio with 9 tools (`scan_url`, `discover_content`,
  `mine_parameters`, `graphql_introspect`, `smuggle_probe`, `recon_subdomains`,
  `fingerprint`, `run_templates`, `decode`), so Claude Code, Claude Desktop or
  any MCP client can drive Hetty. The tools only reach targets you list when
  you start it.
- **AI analyst** (optional, needs an Anthropic API key): rates how likely a
  scanner finding is a false positive, suggests payloads, and drafts a proof of
  concept report.

## What this fork changes, and why

The fork happened in two passes. The commit messages carry the full reasoning;
run `git log 52c83a1..main` to read them.

**June 2026: from proxy to workbench.** Upstream Hetty is a clean, focused proxy,
but it stops at manual testing: there is no scanner, fuzzer or recon. The June
commits add the tools listed above so one self-hosted binary covers
discovery, testing and reporting without a commercial licence. They also add
an in-app Guide, a command palette (Ctrl or Cmd + K), and sidebar modes that
show only the tools you need.

**July 2026: maintenance and security.** The admin interface had not had a
dependency refresh since 2022, and an osv-scanner run found 45 vulnerable npm
packages plus a denial of service advisory in a Go dependency. The next 11
commits:

- repaired CI, which had stopped running because GitHub retired the old action
  versions, and moved it to Go 1.25 and Node 22;
- fixed a flaky test caused by parallel tests sharing one random number source;
- refreshed the admin lockfile and pinned patched versions of vulnerable
  transitive packages, and bumped `golang.org/x/sys` and `golang.org/x/text`;
- upgraded GraphQL Code Generator to v5;
- added tests for the GraphQL API first, then migrated gqlgen from v0.14 to
  v0.17 to clear the gqlparser advisory
  ([GHSA-2hmf-46v7-v6fx](https://github.com/advisories/GHSA-2hmf-46v7-v6fx));
- replaced the unmaintained `react-split-pane` with `allotment`, and fixed a
  Makefile bug that could embed a stale copy of the interface in the binary;
- upgraded the interface to React 18 and Next.js 15;
- added a weekly CI run and a Dependabot configuration.

After those changes osv-scanner reported no known vulnerabilities (31 July 2026).
Dependencies age quickly, though: see [Limits](#limits) for where things stand
now.

## How it compares

| Tool | Licence and cost | Built-in vulnerability scanner | Strongest at |
| --- | --- | --- | --- |
| **Hetty, this fork** | MIT, free | Yes | One self-hosted binary covering proxy, scanner, recon and AI agent access |
| Hetty, upstream | MIT, free | No | A small, clean intercepting proxy |
| [Burp Suite Community](https://portswigger.net/burp/communitydownload) | Proprietary, free | No (Burp Suite Professional, which is paid, has one); Intruder is rate limited | The industry standard manual workflow and the largest extension ecosystem |
| [Caido](https://caido.io) | Proprietary, free plan with limits, paid plans | Through its Scanner plugin | A fast, modern proxy with workflows and a plugin SDK |
| [ZAP](https://www.zaproxy.org) | Apache 2.0, free | Yes, mature | Free automated scanning with many years of field use and CI integrations |
| [mitmproxy](https://mitmproxy.org) | MIT, free | No | Scriptable traffic inspection and modification in Python |

The honest trade-off: this fork bundles more into one free tool than any of the
others, but Burp, Caido, ZAP and mitmproxy all have far more real-world use,
larger communities and regular releases. If you need a mature free scanner
today, ZAP is the safer choice. If you want the proxy, scanner, recon and MCP
access in one place and can live with young code, try this.

## Install

There are no prebuilt binaries for this fork yet, and the `brew`, `snap` and
`scoop` packages install **upstream** Hetty, which does not include the fork's
tools. Build from source:

**Requirements:** Go 1.25 or newer, Node.js 22 or newer, Yarn 1 (classic), and
`make`. Verified on macOS 27 (Apple silicon) with Go 1.27.5, Node.js 26.13 and
Yarn 1.22.22; CI builds on Linux with Go 1.25 and Node.js 22.

```sh
git clone https://github.com/anthonyonazure/hetty.git
cd hetty
make build      # builds the web interface, embeds it, compiles ./hetty
./hetty --version
```

A clean build takes about a minute plus download time and produces a single
binary of roughly 40 MB. `make clean` resets the build output. Local builds
report version `0.0.0`.

`go install` does not work for this fork (the module path is still
`github.com/dstotijn/hetty`, and the web interface has to be built before the
Go code compiles), and the `Dockerfile` still pins upstream's Go 1.17 and
Node.js 16, so it cannot build this fork yet.

## Quick start

1. **Start Hetty.**

   ```sh
   ./hetty
   ```

   By default Hetty listens on `127.0.0.1:8080`, so only this machine can reach
   it. To expose it on purpose, for example as a distributed worker, see
   [Security model](#security-model). The first run
   creates `~/.hetty/` with a database, an extensions folder, and a new root
   certificate and key. It also prints a few "Failed to restore tool state"
   warnings; on a fresh install they are harmless.

2. **Open the interface** at <http://localhost:8080> and create a project under
   **Manage projects**. Hetty only records traffic while a project is open.

3. **Send traffic through the proxy.** Point your browser or system HTTP proxy
   at `127.0.0.1:8080`, or try it from a terminal:

   ```sh
   curl -x http://127.0.0.1:8080 http://example.com/
   ```

   The request appears under **Proxy, Logs**.

4. **Trust the root certificate** to intercept HTTPS. Either add
   `~/.hetty/hetty_cert.pem` to your browser or system trust store yourself, or
   run `./hetty cert install` (add `--firefox` or `--java` for those trust
   stores). Anyone holding that certificate's private key can impersonate any
   website to your machine, so remove it with `./hetty cert uninstall` when you
   stop using Hetty.

5. **Scan something you are allowed to test.** Open **Scanner, Scan URL**, or
   use **Send to Scanner** on a request in the log. Passive findings appear on
   their own as you browse.

## Command line

`hetty --help` still prints upstream's shorter help text and does not yet list
the fork's options. The full set:

| Flag | What it does |
| --- | --- |
| `--addr` | Address to listen on (default `127.0.0.1:8080`, this machine only; `:8080` means every interface) |
| `--auth-token` | Require this token for the web interface and API (HTTP Basic password, `Authorization: Bearer`, or `X-Hetty-Token`) |
| `--insecure-no-auth` | Allow listening on a network-reachable address without `--auth-token` (Hetty refuses by default) |
| `--tls` | Also serve the web interface and API over HTTPS on the same port, with a certificate from Hetty's own root certificate; other machines must then use HTTPS (see [Security model](#security-model)) |
| `--allowed-origins` | Comma-separated extra origins the web interface and API accept, such as `http://hetty.lab.example:8080`, for reaching Hetty by a DNS name or through a reverse proxy |
| `--cert`, `--key`, `--db` | Root certificate, key and database paths (default under `~/.hetty/`) |
| `--chrome` | Launch Chrome configured to use the proxy |
| `--rate` | Requests per second cap for the scanner, Intruder and spider (0 means no cap) |
| `--upstream-proxy` | Send outbound traffic through an `http://`, `https://` or `socks5://` proxy |
| `--dns-addr`, `--dns-domain` | Run the DNS collaborator for a domain delegated to Hetty |
| `--ai-key`, `--ai-model` | Enable the AI analyst (falls back to `ANTHROPIC_API_KEY`) |
| `--shodan-key` | Enable Shodan lookups (falls back to `SHODAN_API_KEY`) |
| `--msf-url`, `--msf-user`, `--msf-pass` | Connect to a Metasploit RPC server for `nuke` sweeps |
| `--msf-cert` | Trust this certificate for the Metasploit RPC server: msfrpcd's own (trusted exactly as presented) or the authority that signed it |
| `--msf-insecure` | Skip the Metasploit certificate check (off by default) |
| `--ext-allowed-hosts` | Hosts extensions may send requests to, besides the one they are handling and the project scope (see [Limits](#limits)) |
| `--verbose`, `--json` | Verbose logs, or logs as JSON |
| `--version` | Print the version |

Subcommands (each has its own `--help`). The examples assume you copied the
binary onto your `PATH`; from the repository folder, use `./hetty` instead.

```sh
# Fail a CI job when a high or critical finding appears
hetty scan --target https://staging.example.com/ --crawl --fail-on high --format md --output report.md

# Headless attack surface sweep (modes: recon, web, full, nuke)
hetty sweep --targets example.com,api.example.com --mode web

# MCP server over stdio, for AI agents, limited to the targets you list
hetty mcp --allowed-targets example.com,*.example.com

# Add or remove the root certificate from trust stores
hetty cert install
hetty cert uninstall
```

To use the MCP server from Claude Code, for example:

```sh
claude mcp add hetty -- /path/to/hetty mcp --allowed-targets example.com,*.example.com
```

The allow-list is fixed when the server starts, so an agent cannot widen it.
Every tool that touches the network refuses a target that is not on it, and
the tools that follow redirects do not follow one off it. With no list, those
tools refuse everything; only `decode` works. Entries are separated by commas:

- `example.com` allows exactly that host, on any port;
- `*.example.com` allows its subdomains, not `example.com` itself
  (`recon_subdomains` may still enumerate `example.com`);
- an IP address or a range such as `10.0.0.0/24` allows targets written as IP
  addresses in it. Host names are never resolved to match a range, so list
  them by name.

The list can also come from the `HETTY_MCP_ALLOWED_TARGETS` environment
variable, which is added to the flag.

<details>
<summary><b>REST API endpoints</b></summary>

All endpoints sit next to the GraphQL API on the same address and are covered
by `--auth-token` when it is set. Requests that change data must send
`Content-Type: application/json`. Most scanner and testing endpoints work on
the currently open project.

| Tool | Endpoints |
| --- | --- |
| Scanner | `POST /api/scanner/scan`, `POST /api/scanner/crawl-scan`, `GET/DELETE /api/scanner/issues`, `GET /api/scanner/checks`, `GET /api/scanner/report?format=html\|md` |
| Templated scanner | `GET /api/template`, `POST /api/template/run` |
| Spider and JS crawler | `POST /api/spider/crawl`, `POST /api/browser/crawl` |
| Intruder | `POST /api/intruder/positions`, `POST /api/intruder/run` |
| Decoder, Comparer, Sequencer | `GET /api/decoder/codecs`, `POST /api/decoder`, `POST /api/decoder/smart`, `POST /api/comparer`, `POST /api/sequencer` |
| Match and replace | `GET/PUT /api/rules` |
| Macros and auth profiles | `GET/PUT/DELETE /api/macros`, `POST /api/macros/run`, `GET/PUT/DELETE /api/session/profiles` |
| Authorization tester | `POST /api/authz/analyze` |
| Discovery and wordlists | `POST /api/discovery`, `GET /api/wordlists`, `GET /api/wordlists/{name}` |
| Site map and annotations | `GET/DELETE /api/sitemap`, `POST /api/sitemap/ingest`, `GET/PUT/DELETE /api/annotations` |
| JWT | `POST /api/jwt/parse`, `/api/jwt/sign`, `/api/jwt/alg-none`, `/api/jwt/brute` |
| Parameter miner, GraphQL, smuggling | `POST /api/paramminer`, `POST /api/gql/introspect`, `POST /api/smuggle` |
| WebSocket | `GET /api/websocket/connections`, `GET /api/websocket/messages`, `DELETE /api/websocket`, `POST /api/wsrepeater` |
| Proof of concept generators | `POST /api/poc/csrf`, `POST /api/poc/clickjacking` |
| Collaborator | `POST /api/collab/token`, `GET /api/collab/interactions?token=...` (callbacks arrive at `/oob/<token>`) |
| Extensions | `GET /api/extensions`, `POST /api/extensions/reload`, `GET /api/extensions/actions`, `POST /api/extensions/actions/run` |
| AI analyst | `GET /api/ai/status`, `POST /api/ai/triage`, `POST /api/ai/payloads`, `POST /api/ai/report` |
| Recon | `POST /api/recon/subdomains`, `POST /api/recon/fingerprint`, `POST /api/portscan`, `POST /api/tlsscan`, `POST /api/wafdetect`, `POST /api/screenshot`, `POST /api/osint/shodan` |
| Attack surface | `POST /api/asm/run`, `GET /api/asm/workspace`, `GET/PUT/DELETE /api/asm/workspaces`, `GET /api/msf/status` |
| Asset graph | `GET /api/assets`, `GET /api/assets/interesting`, `GET /api/assets/related`, `GET /api/assets/stats` |
| Workflows and monitoring | `GET/PUT/DELETE /api/workflows`, `POST /api/workflows/run`, `GET/PUT/DELETE /api/monitor/schedules`, `POST /api/monitor/run`, `GET /api/monitor/diffs` |
| Distributed | `GET/PUT/DELETE /api/cluster/workers`, `POST /api/cluster/run` |
| External tools | `GET /api/exttools`, `POST /api/exttools/run`, `GET /api/exttools/job`, `POST /api/exttools/stop` |
| Save destinations | `GET/PUT/DELETE /api/vault/destinations`, `POST /api/vault/save` |
| Settings | `/api/settings` |

</details>

## Security model

Hetty's web interface and API share a port with the proxy and can start scans,
run external tools and change project data, so they are locked down by default:

- **This machine only.** Hetty listens on `127.0.0.1:8080` unless you pass
  `--addr`, and it refuses to listen anywhere other machines can reach
  without `--auth-token` (override with `--insecure-no-auth`).
- **Only Hetty's own pages.** The interface and API refuse requests that a
  browser sends on behalf of another website: an unrecognised `Host` header, an
  `Origin` header from another site, or an API write that is not JSON. Command
  line clients such as `curl`, which send no `Origin`, still work. Proxied
  traffic and collaborator callbacks are not affected.
- **External tools take only safe extra arguments.** Each tool has a short list
  of flags it accepts. Flags that write files, load scripts, plugins, templates
  or config, or run other programs are refused, and so are targets that start
  with `-`. Wordlists and other files passed to a tool, and local files or
  folders given as a target, may not point at hidden files, system folders or
  credential stores, and secret scanners will not sweep the whole disk or
  home folder. These file checks are a best-effort extra layer; the token
  requirement is what keeps strangers away from the tools.
  The External tools page shows the allowed flags for each tool, and saved
  workflows and monitors are checked the same way.
- **No framing by other sites.** Hetty's pages cannot be embedded in another
  site's page.

To expose Hetty on purpose, for example as a distributed worker, pass
`--addr 0.0.0.0:8080 --auth-token <token>`. If you reach it by a DNS
name rather than `localhost` or an IP address, add that origin with
`--allowed-origins`. Add `--tls` so the token and everything you see in the
interface cross the network encrypted:

- Hetty then also serves HTTPS on the same port, so the proxy keeps working
  for browsers and tools already pointed at it.
- The certificate is signed by Hetty's own root certificate. A browser that
  trusts it (`hetty cert install`) shows no warning for
  `https://localhost:8080` or the address Hetty listens on.
- Other machines must use `https://`. Their plain-HTTP requests to the
  interface and API are refused before the token is checked. This machine,
  collaborator callbacks and proxied traffic are not affected.
- Distributed workers started with `--tls` are reached at their `https://`
  address. The machine that coordinates them must trust each worker's root
  certificate, since each Hetty has its own.

Without `--tls`, Hetty prints a warning at startup whenever it listens on a
network address with a token, because the token would cross the network
unencrypted.

Hetty also keeps its own outbound connections honest:

- Monitoring alerts and secure WebSocket connections through the proxy
  verify the server's certificate.
- Distributed workers' tokens are never sent on to a redirected address.
- The crawler does not follow redirects outside the crawl's scope, and
  Crawl & Scan (which attacks what it crawls) always stays on the target's
  host unless you list other hosts.
- The JavaScript crawler and screenshots run Chrome with a filter in front of
  it. Chrome reaches the target's hosts at any address, and other hosts only
  at public internet addresses, so a page can load scripts and fonts from a
  CDN but cannot make Chrome reach this machine, your private network or a
  cloud metadata address. The JavaScript crawler also stays on the seed's host
  plus any hosts you list (its "Same host only" switch is always on), and
  refuses page loads, frames and redirects that lead elsewhere. Pop-ups are
  blocked.
- `hetty mcp` tools only reach the targets you list (see
  [Command line](#command-line)).
- The Metasploit RPC connection checks the server's certificate. msfrpcd makes
  itself a self-signed certificate, so either pass it with `--msf-cert`, or
  run msfrpcd on this machine without SSL (`-S`) and use
  `http://127.0.0.1:55553/api/`, which never leaves the machine.
  `--msf-insecure` skips the check, and Hetty warns when that sends the
  password to another machine. Redirects from the RPC server are not followed.
- Extensions send requests (`hetty.send`) only to the host of the request
  they are handling, hosts in the project scope, and hosts you list with
  `--ext-allowed-hosts`. Redirects are checked the same way, and Hetty's own
  address is never reachable from an extension. These requests go out
  directly, not through an `HTTP_PROXY` setting.
- The proxy never connects back to Hetty's own port on this machine. Open the
  interface directly (`http://localhost:8080`) rather than through the proxy.
- Reports and snapshots saved to a local folder stay inside that folder.

The proxy port itself has no login, by design: anyone who can reach it can send
traffic through it. That is one more reason to keep the default address.

## Limits

Read these before you rely on the fork.

- **Young code, one maintainer.** The fork's features were written over three
  days in June 2026. They have unit tests but little real-world use, unlike the
  upstream proxy core.
- **No releases.** No tagged versions, binaries or packages yet, and the
  GoReleaser and Docker files are not in working order for this fork.
- **Dependencies are behind again.** An osv-scanner run on 15 December 2026
  lists 50 advisories across 19 packages. All but one are npm packages used to
  build the web interface (Next.js among them); the interface ships as static
  files, so most of those never run inside Hetty. The one Go finding is
  `github.com/gobwas/ws`, used to talk to a local Chrome. The Dependabot
  configuration has not opened any pull requests on this fork, so these are
  not being picked up automatically.
- **The template engine is a subset of nuclei.** It understands status, word and
  regex matchers with and/or conditions, so many community nuclei templates
  will not load or will behave differently. For the full nuclei engine, use the
  External tools page with nuclei installed.
- **The crawler follows links but does not submit forms.** Inputs that only
  appear behind a form are tested when you proxy or scan a request that uses
  them.
- **The JavaScript crawler and screenshots run a real Chrome.** A page they
  load can still send requests to public internet hosts, as any browser would.
  Only page loads are held to the crawl's hosts, and when you list several
  hosts, a frame from one of them can still move itself to a public page
  (Chrome runs it apart from the page, out of reach of that check; links in
  frames are never crawled). Use them only on targets you are allowed to test.
- **Bodies over 32 MiB stream through the proxy instead of being inspected.**
  Hetty holds at most the first 32 MiB of a request or response for the
  request log, intercept, match and replace, extensions, the scanner and the
  site map, then passes the whole body on unchanged. Edits to such a body are
  not applied (header edits are), and a compressed one stays compressed. Each
  large transfer in flight still costs a few hundred MB while it passes
  (about 600 MB with a project open in testing, whatever the body's size), so
  many at once add up. Compressed responses that would inflate past 32 MB are
  passed through without being decoded.
- **`hetty mcp` trusts its allow-list by name.** A host on the list is reached
  at whatever address it resolves to, so list only hosts you are allowed to
  test.
- **Live WebSocket history is capped.** It keeps the newest 10,000 messages
  and 16 MB of message text, shortens any single message over 64 KB (marked
  as truncated), and keeps at most 1,000 connections, forgetting closed ones
  (oldest first) before open ones.
- **Extensions run under limits, and a hard memory cap is not one of them.**
  Loading an extension gets 5 seconds, and each later call into it (a hook, a
  check, an action, a payload function) gets 2 seconds, with a call depth of
  1,000. An extension that goes
  over, or whose call grows Hetty's memory by more than 256 MB, is stopped
  until you reload extensions; a hook stopped part way changes nothing.
  Built-ins that make a big string or array in one step (`repeat`,
  `padStart`, `padEnd`, `join`, `fill`) refuse results over 16 MB (for
  `fill`, about a million items), and each extension's store holds at most
  4 MB. The JavaScript engine has no memory
  limit of its own, so the memory check is approximate: it watches Hetty as a
  whole, and other one-step built-ins (a large typed array, say) can still
  allocate before the extension is stopped. Install only extensions you trust.
- **The site map is capped.** It keeps up to 2,000 hosts and 100,000 paths,
  32 path levels deep, with at most 50 values per list (parameters, methods,
  statuses), and about 32 MB once saved. Past a limit, new entries are not
  recorded and the API marks the map as truncated; what is already there
  keeps counting. Use project scope to keep it to the hosts you care about. A
  saved site map over about 32 MB (possible only from before this limit) is
  not loaded; Hetty starts with an empty map instead.
- **The Dashboard and asset graph do not see proxy or scanner results.** They
  are filled by recon tools, sweeps, monitors and workflows, so after a manual
  testing session the dashboard stays empty.
- **Some features need things Hetty does not ship:** Chrome (JavaScript crawler,
  screenshots, `--chrome`), the external command line tools, a Metasploit RPC
  server, a Shodan key, or an Anthropic API key.
- **Known interface bug:** the expanded sidebar shows its labels as underlined
  browser links, most likely a leftover from the Next.js 15 upgrade. The pages
  themselves work.
- **Upstream documentation covers the core only.** [hetty.xyz/docs](https://hetty.xyz/docs)
  documents the proxy, intercept, sender, scope and projects. The fork's tools
  are documented in the in-app Guide and in this README.

## Responsible use

Hetty includes active scanning, fuzzing, brute forcing, out of band callbacks
and optional exploitation through Metasploit. Use them only against systems you
own or have written permission to test, and follow the rules of any bug bounty
program you take part in.

## Credits

- **Hetty** was created by [David Stotijn](https://github.com/dstotijn) and is
  developed at [dstotijn/hetty](https://github.com/dstotijn/hetty) with its
  contributors. This fork would not exist without that foundation.
  [Sponsor the original author](https://github.com/sponsors/dstotijn).
- Upstream thanks the [Hacker101 community on Discord](https://www.hacker101.com/discord)
  for encouragement and early feedback.
- The font used in the logo and admin interface is
  [JetBrains Mono](https://www.jetbrains.com/lp/mono/).
- The fork's checks, wordlists, secret patterns and tool catalog draw on ideas
  from Burp Suite, nuclei, ffuf, SecLists, PayloadsAllTheThings,
  secrets-patterns-db, trufflehog, Sn1per, reNgine and Osmedeus.

## Licence

[MIT](LICENSE). Copyright (c) 2021 David Stotijn. The fork's changes are
released under the same licence.
