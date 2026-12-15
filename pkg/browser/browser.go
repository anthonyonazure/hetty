// Package browser implements a JavaScript-rendering crawler. The static spider
// only parses server-returned HTML, so it misses endpoints that a single-page
// app builds at runtime. This crawler drives a headless Chrome (via chromedp),
// lets each page's JavaScript execute, and then extracts links and form actions
// from the rendered DOM — surfacing routes the static crawler never sees.
//
// The crawl stays on its scope: the seed's host plus any AllowedHosts. A
// rendered page can reach far more than its links (redirects, scripts that
// navigate, frames, requests to other addresses), so the browser is held to the
// scope in two ways. Its only route out is a local scope proxy (pkg/scopeproxy)
// that reaches other hosts only at public internet addresses, for assets such
// as CDN scripts. And page navigations (top level, frames and redirects) to
// hosts outside the scope are refused. One gap is left on purpose: when the
// scope has several hosts, Chrome may run a frame from another of them in its
// own process, where that check does not reach, so such a frame can still move
// itself to a public page. That gives a page no more reach than the scripts
// and images it may already load, links inside frames are never crawled, and
// the scope proxy still refuses every non-public address of a host outside the
// scope. Closing it would mean either turning off Chrome's site isolation, a
// security boundary worth keeping, or intercepting each isolated frame on its
// own, which the browser library in use does not make practical.
//
// Chrome must be installed for live crawling; the BFS and URL-handling logic is
// exercised independently of the browser in tests.
package browser

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/dstotijn/hetty/pkg/scopeproxy"
)

// Options configures a render-crawl.
type Options struct {
	MaxDepth  int `json:"maxDepth"`
	MaxPages  int `json:"maxPages"`
	WaitMs    int `json:"waitMs"` // settle time after navigation for JS to render
	TimeoutMs int `json:"timeoutMs"`
	// SameHostOnly is accepted for compatibility but has no effect: this
	// crawler always stays on the seed's host plus AllowedHosts.
	SameHostOnly bool `json:"sameHostOnly"`
	// AllowedHosts are hosts the crawl may visit besides the seed's. Ports
	// are not part of the match.
	AllowedHosts []string `json:"allowedHosts"`
}

// Page is one rendered page.
type Page struct {
	URL   string   `json:"url"`
	Title string   `json:"title"`
	Depth int      `json:"depth"`
	Links []string `json:"links"`
	Error string   `json:"error,omitempty"`
}

// Result is the crawl output.
type Result struct {
	Seed  string   `json:"seed"`
	Pages []Page   `json:"pages"`
	URLs  []string `json:"urls"`
	// Blocked lists what the browser was stopped from reaching: page
	// navigations outside the scope, and hosts outside it that were not at a
	// public address. At most about 100 entries of each.
	Blocked []string `json:"blocked,omitempty"`
}

// visitFunc renders a single URL and returns its title and discovered links.
type visitFunc func(ctx context.Context, rawURL string, waitMs int) (title string, links []string, err error)

// Crawler performs JS-rendered crawls.
type Crawler struct {
	visit visitFunc
	// allowAddr decides which addresses hosts outside the scope may be
	// reached at; nil means public internet addresses only. Tests change it.
	allowAddr func(net.IP) bool
}

// New returns a render-crawler backed by headless Chrome.
func New() *Crawler {
	return &Crawler{visit: chromedpVisit}
}

// extractScript collects link-like URLs from the rendered DOM.
const extractScript = `JSON.stringify(
  Array.from(document.querySelectorAll('a[href]')).map(a => a.href)
    .concat(Array.from(document.querySelectorAll('form[action]')).map(f => f.action))
    .concat(Array.from(document.querySelectorAll('[data-href],[data-url]')).map(e => e.getAttribute('data-href') || e.getAttribute('data-url')))
)`

// chromedpVisit drives headless Chrome to render rawURL.
func chromedpVisit(ctx context.Context, rawURL string, waitMs int) (string, []string, error) {
	var title, raw string
	err := chromedp.Run(ctx,
		chromedp.Navigate(rawURL),
		chromedp.Sleep(time.Duration(waitMs)*time.Millisecond),
		chromedp.Title(&title),
		chromedp.Evaluate(extractScript, &raw),
	)
	if err != nil {
		return "", nil, err
	}
	var links []string
	_ = json.Unmarshal([]byte(raw), &links)
	return title, links, nil
}

// Crawl renders pages starting from seed, following links in scope.
func (c *Crawler) Crawl(ctx context.Context, seed string, opts Options) (Result, error) {
	defaults(&opts)
	seedURL, err := url.Parse(seed)
	if err != nil || seedURL.Host == "" {
		return Result{}, errInvalidSeed
	}
	scope := crawlScope(seedURL, opts)

	guard, err := scopeproxy.Start(scope, c.allowAddr)
	if err != nil {
		return Result{}, err
	}
	defer guard.Close()

	execOpts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.NoFirstRun, chromedp.NoDefaultBrowserCheck, chromedp.IgnoreCertErrors)
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, append(execOpts, guard.ChromeOptions()...)...)
	defer cancelAlloc()

	browserCtx, cancelBrowser := chromedp.NewContext(allocCtx)
	defer cancelBrowser()

	if opts.TimeoutMs > 0 {
		var cancel context.CancelFunc
		browserCtx, cancel = context.WithTimeout(browserCtx, time.Duration(opts.TimeoutMs)*time.Millisecond)
		defer cancel()
	}

	var refused blockedList
	if err := chromedp.Run(browserCtx, refuseNavigationsOutside(browserCtx, scope, &refused)); err != nil {
		return Result{}, err
	}

	res, err := crawlWith(browserCtx, seed, opts, c.visit)
	res.Blocked = append(refused.list(), guard.Refused()...)
	return res, err
}

// refuseNavigationsOutside makes the browser fail every page navigation (top
// level, frame, or redirect) to a host outside scope. Requests are paused
// until answered, so if answering fails the navigation fails too.
func refuseNavigationsOutside(ctx context.Context, scope *scopeproxy.Scope, refused *blockedList) chromedp.Action {
	chromedp.ListenTarget(ctx, func(ev interface{}) {
		e, ok := ev.(*fetch.EventRequestPaused)
		if !ok {
			return
		}
		// Event handlers must not block, so answer from a goroutine.
		go func() {
			c := chromedp.FromContext(ctx)
			if c == nil || c.Target == nil {
				return
			}
			exec := cdp.WithExecutor(ctx, c.Target)
			if e.Request != nil && scope.Contains(e.Request.URL) {
				_ = fetch.ContinueRequest(e.RequestID).Do(exec)
				return
			}
			if e.Request != nil {
				refused.add("navigation to " + e.Request.URL)
			}
			_ = fetch.FailRequest(e.RequestID, network.ErrorReasonBlockedByClient).Do(exec)
		}()
	})
	return fetch.Enable().WithPatterns([]*fetch.RequestPattern{
		{URLPattern: "*", ResourceType: network.ResourceTypeDocument},
	})
}

// blockedList collects refused navigations for the result.
type blockedList struct {
	mu    sync.Mutex
	items []string
}

func (b *blockedList) add(s string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.items) < 100 {
		b.items = append(b.items, s)
	}
}

func (b *blockedList) list() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.items...)
}

// crawlScope is the seed's host plus AllowedHosts.
func crawlScope(seed *url.URL, opts Options) *scopeproxy.Scope {
	return scopeproxy.NewScope(append([]string{seed.Hostname()}, opts.AllowedHosts...)...)
}

func defaults(o *Options) {
	if o.MaxPages <= 0 {
		o.MaxPages = 50
	}
	if o.WaitMs <= 0 {
		o.WaitMs = 1000
	}
}

// crawlWith runs the breadth-first crawl using the supplied visit function. It
// is browser-agnostic and exercised directly in tests.
func crawlWith(ctx context.Context, seed string, opts Options, visit visitFunc) (Result, error) {
	defaults(&opts)

	seedURL, err := url.Parse(seed)
	if err != nil || seedURL.Host == "" {
		return Result{}, errInvalidSeed
	}
	scope := crawlScope(seedURL, opts)

	result := Result{Seed: seed}
	visited := map[string]bool{normalize(seed): true}
	current := []string{seed}

	for depth := 0; depth <= opts.MaxDepth && len(result.Pages) < opts.MaxPages; depth++ {
		if len(current) == 0 {
			break
		}
		budget := opts.MaxPages - len(result.Pages)
		if budget < len(current) {
			current = current[:budget]
		}

		var next []string
		for _, u := range current {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			title, links, err := visit(ctx, u, opts.WaitMs)
			page := Page{URL: u, Title: title, Depth: depth}
			if err != nil {
				page.Error = err.Error()
			}

			for _, link := range links {
				abs := resolve(seedURL, link)
				if abs == "" {
					continue
				}
				key := normalize(abs)
				if visited[key] || !scope.Contains(abs) {
					continue
				}
				visited[key] = true
				page.Links = append(page.Links, abs)
				next = append(next, abs)
			}

			result.Pages = append(result.Pages, page)
			result.URLs = append(result.URLs, u)
		}
		current = next
	}

	return result, nil
}

var errInvalidSeed = &crawlError{"browser: seed must be an absolute URL"}

type crawlError struct{ msg string }

func (e *crawlError) Error() string { return e.msg }

func resolve(base *url.URL, link string) string {
	link = strings.TrimSpace(link)
	if link == "" || strings.HasPrefix(link, "javascript:") || strings.HasPrefix(link, "mailto:") ||
		strings.HasPrefix(link, "tel:") || strings.HasPrefix(link, "#") || strings.HasPrefix(link, "data:") {
		return ""
	}
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(u)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return ""
	}
	abs.Fragment = ""
	return abs.String()
}

func normalize(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/")
}
