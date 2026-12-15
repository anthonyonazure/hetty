package cluster

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A worker (or a gateway in front of it) answering with a redirect must not
// receive the worker token at the redirected destination.
func TestTokenNotForwardedOnRedirect(t *testing.T) {
	var leaked int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hetty-Token") != "" {
			atomic.AddInt32(&leaked, 1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer elsewhere.Close()
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer worker.Close()

	e := New()
	_, _ = e.Run(context.Background(), []Worker{{Name: "w", URL: worker.URL, Token: "worker-secret"}}, []string{"example.com"}, "portscan")
	if n := atomic.LoadInt32(&leaked); n != 0 {
		t.Fatal("worker token was sent to the redirected destination")
	}
}
