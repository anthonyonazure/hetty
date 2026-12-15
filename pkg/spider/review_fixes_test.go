package spider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A redirect from the target must not take the crawler outside its scope.
func TestCrawlDoesNotFollowRedirectsOutOfScope(t *testing.T) {
	var offScope int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&offScope, 1)
		_, _ = w.Write([]byte("internal"))
	}))
	defer other.Close()
	// Same machine, different host name, so it is out of scope.
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otherURL+"/secret", http.StatusFound)
	}))
	defer target.Close()

	_, _ = New().Crawl(context.Background(), target.URL+"/", Options{MaxPages: 5, MaxDepth: 2, SameHostOnly: true})
	if n := atomic.LoadInt32(&offScope); n != 0 {
		t.Fatalf("crawler followed a redirect to an out-of-scope host (%d request(s))", n)
	}
}
