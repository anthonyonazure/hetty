package browser

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// needChrome skips a test when no Chrome is installed. The skip says so, so a
// run that skipped is never mistaken for one that passed.
func needChrome(t *testing.T) {
	t.Helper()
	for _, p := range []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
	} {
		if _, err := os.Stat(p); err == nil {
			return
		}
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"} {
		if _, err := exec.LookPath(name); err == nil {
			return
		}
	}
	t.Skip("SKIPPED: Chrome is not installed, so the browser was not tested")
}

// otherSite is a server under a different host name ("localhost") from the
// target ("127.0.0.1"), recording the paths it is asked for.
type otherSite struct {
	*httptest.Server
	base  string
	mu    sync.Mutex
	paths []string
}

func newOtherSite(t *testing.T) *otherSite {
	o := &otherSite{}
	o.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		o.paths = append(o.paths, r.URL.Path)
		o.mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, ".js"):
			w.Header().Set("Content-Type", "text/javascript")
			_, _ = w.Write([]byte("window.otherAssetLoaded = true;"))
		default:
			_, _ = w.Write([]byte(`<html><head><title>other site</title></head><body><a href="/deeper">deeper</a></body></html>`))
		}
	}))
	t.Cleanup(o.Close)
	o.base = strings.Replace(o.URL, "127.0.0.1", "localhost", 1)
	return o
}

func (o *otherSite) got() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.paths...)
}

// targetSite links, loads, frames, redirects and navigates to the other site
// in every way a page can.
func targetSite(t *testing.T, other string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><head><title>target</title>
<script src="` + other + `/asset.js"></script></head><body>
<a href="/next">next</a> <a href="/redirect">redirect</a> <a href="/jsnav">jsnav</a>
<a href="` + other + `/linked">other site</a>
<iframe src="` + other + `/frame"></iframe>
<script>window.open("` + other + `/popup");</script>
</body></html>`))
		case "/next":
			_, _ = w.Write([]byte(`<html><head><title>next</title></head><body>in scope</body></html>`))
		case "/redirect":
			http.Redirect(w, r, other+"/redirected", http.StatusFound)
		case "/jsnav":
			_, _ = w.Write([]byte(`<html><body><script>location.href = "` + other + `/navigated";</script></body></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func crawlTarget(t *testing.T, c *Crawler, target string) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx, target+"/", Options{MaxDepth: 2, MaxPages: 20, WaitMs: 400, TimeoutMs: 80000})
	skipIfNoSandbox(t, err)
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	visited := strings.Join(res.URLs, " ")
	if !strings.Contains(visited, target+"/next") {
		t.Fatalf("the crawl did not reach an in-scope page, so it proved nothing: visited %v, pages %+v", res.URLs, res.Pages)
	}
	return res
}

// With the real address policy, a page on the target cannot make the browser
// reach another host on this machine at all: not by script, frame, link,
// redirect or navigation.
func TestBrowserCrawlCannotReachOtherLocalHosts(t *testing.T) {
	needChrome(t)
	other := newOtherSite(t)
	target := targetSite(t, other.base)

	res := crawlTarget(t, New(), target.URL)
	if got := other.got(); len(got) != 0 {
		t.Fatalf("the browser reached a host outside the scope: %v", got)
	}
	if len(res.Blocked) == 0 {
		t.Error("nothing was reported as blocked")
	}
}

// With every address treated as public, assets from another host load (so
// the browser really can reach it), but page navigations there are still
// refused: the crawl itself stays on the target.
func TestBrowserCrawlRefusesNavigationsOffScope(t *testing.T) {
	needChrome(t)
	other := newOtherSite(t)
	target := targetSite(t, other.base)

	c := New()
	c.allowAddr = func(net.IP) bool { return true }
	res := crawlTarget(t, c, target.URL)

	got := strings.Join(other.got(), " ")
	if !strings.Contains(got, "/asset.js") {
		t.Fatalf("the asset from another host did not load, so this run proved nothing: %q", got)
	}
	for _, path := range []string{"/linked", "/frame", "/redirected", "/navigated", "/deeper", "/popup"} {
		if strings.Contains(got, path) {
			t.Errorf("the browser navigated off the scope to %s (other site saw %q)", path, got)
		}
	}
	for _, u := range res.URLs {
		if strings.HasPrefix(u, other.base) {
			t.Errorf("crawled %s, outside the scope", u)
		}
	}
}

// A frame from another in-scope host is cross-site, so Chrome may run it in its
// own process, out of reach of the navigation check. The address policy still
// holds there: when the frame moves itself to a local host outside the scope,
// the attempt is refused and reported.
func TestBrowserCrawlIsolatedFramesCannotReachLocalHosts(t *testing.T) {
	needChrome(t)
	ln6, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("SKIPPED: no IPv6 loopback for a third host")
	}
	var escaped, framed int32
	third := &httptest.Server{Listener: ln6, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&escaped, 1)
		_, _ = w.Write([]byte("<html><body>third host</body></html>"))
	})}}
	third.Start()
	defer third.Close()
	thirdBase := "http://" + ln6.Addr().String()

	frameHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&framed, 1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><script>setTimeout(function () { location.href = "` + thirdBase + `/escaped"; }, 50);</script></body></html>`))
	}))
	defer frameHost.Close()
	frameBase := strings.Replace(frameHost.URL, "127.0.0.1", "localhost", 1)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/next" {
			_, _ = w.Write([]byte(`<html><head><title>next</title></head><body>in scope</body></html>`))
			return
		}
		_, _ = w.Write([]byte(`<html><body><a href="/next">next</a><iframe src="` + frameBase + `/inner"></iframe></body></html>`))
	}))
	defer target.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	res, err := New().Crawl(ctx, target.URL+"/", Options{MaxDepth: 1, MaxPages: 5, WaitMs: 1000, TimeoutMs: 80000, AllowedHosts: []string{"localhost"}})
	skipIfNoSandbox(t, err)
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	if atomic.LoadInt32(&framed) == 0 {
		t.Fatalf("the in-scope frame never loaded, so this proved nothing: %+v", res.Pages)
	}
	if !strings.Contains(strings.Join(res.Blocked, " "), ln6.Addr().String()) {
		t.Fatalf("the frame's move to the third host was never attempted and refused, so this proved nothing: blocked %v", res.Blocked)
	}
	if n := atomic.LoadInt32(&escaped); n != 0 {
		t.Fatalf("a frame reached a local host outside the scope (%d request(s))", n)
	}
}

// skipIfNoSandbox skips, saying so, where Chrome cannot start because the
// system refuses its sandbox (some Linux build machines). Hetty's browser
// features cannot run there either, with or without these checks.
func skipIfNoSandbox(t *testing.T, err error) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), "No usable sandbox") {
		t.Skip("SKIPPED: Chrome cannot start here (the system refuses its sandbox), so the browser was not tested")
	}
}
