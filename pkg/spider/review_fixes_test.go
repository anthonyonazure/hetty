package spider

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// routedCrawler maps made-up host names to local test servers, so scope tests
// do not depend on how this machine resolves names.
func routedCrawler(routes map[string]string) *Crawler {
	c := New()
	c.newClient = func(timeout time.Duration) *http.Client {
		return &http.Client{Timeout: timeout, Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				if to, ok := routes[strings.TrimSuffix(strings.ToLower(host), ".")]; ok {
					addr = to
				}
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		}}
	}
	return c
}

// A redirect from the target must not take the crawler outside its scope,
// whatever the redirect status, and the blocked redirect is reported.
func TestCrawlDoesNotFollowRedirectsOutOfScope(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		var offScope, seedHits int32
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&offScope, 1)
		}))
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&seedHits, 1)
			http.Redirect(w, r, "http://offscope.test/secret", code)
		}))
		c := routedCrawler(map[string]string{
			"target.test":   strings.TrimPrefix(target.URL, "http://"),
			"offscope.test": strings.TrimPrefix(other.URL, "http://"),
		})
		res, err := c.Crawl(context.Background(), "http://target.test/", Options{MaxPages: 5, MaxDepth: 2, SameHostOnly: true})
		other.Close()
		target.Close()
		if err != nil {
			t.Fatalf("%d: crawl: %v", code, err)
		}
		if atomic.LoadInt32(&seedHits) == 0 {
			t.Fatalf("%d: the seed was never fetched, so the test proves nothing", code)
		}
		if n := atomic.LoadInt32(&offScope); n != 0 {
			t.Errorf("%d: crawler followed a redirect to an out-of-scope host (%d request(s))", code, n)
		}
		if len(res.Pages) == 0 || !strings.Contains(res.Pages[0].Error, "out-of-scope") {
			t.Errorf("%d: blocked redirect not reported: %+v", code, res.Pages)
		}
	}
}

// Redirects within scope still work, including other spellings of the same
// host (upper case, trailing root dot).
func TestCrawlFollowsInScopeRedirects(t *testing.T) {
	var landed int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/landing" {
			atomic.AddInt32(&landed, 1)
			_, _ = w.Write([]byte("<html>ok</html>"))
			return
		}
		http.Redirect(w, r, "http://TARGET.test./landing", http.StatusFound)
	}))
	defer target.Close()
	c := routedCrawler(map[string]string{"target.test": strings.TrimPrefix(target.URL, "http://")})
	if _, err := c.Crawl(context.Background(), "http://target.test/", Options{MaxPages: 5, MaxDepth: 1, SameHostOnly: true}); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&landed) == 0 {
		t.Fatal("an in-scope redirect (same host, other spelling) was not followed")
	}
}

func TestCanonicalHost(t *testing.T) {
	cases := map[string]string{
		"Example.COM.": "example.com",
		"::0001":       "::1",
		"[::1]":        "::1",
		"127.0.0.1":    "127.0.0.1",
	}
	for in, want := range cases {
		if got := canonicalHost(in); got != want {
			t.Errorf("canonicalHost(%q) = %q, want %q", in, got, want)
		}
	}
}
