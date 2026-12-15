package ext

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func countingServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if h != nil {
			h(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// sender is an extension whose action sends to the URL in the request body,
// while handling the request in the request URL.
const sender = `hetty.registerAction({id: "send", name: "send", run: function (req) {
  try { return "ok:" + hetty.send({url: req.body}).status; } catch (e) { return "err:" + e; }
}});`

func trySend(t *testing.T, x *Extension, handling, to string) string {
	t.Helper()
	res, err := x.runAction(x.actions[0], ActionRequest{Method: "GET", URL: handling, Body: to})
	if err != nil {
		return "err:" + err.Error()
	}
	return res.Output
}

func asLocalhost(u string) string { return strings.Replace(u, "127.0.0.1", "localhost", 1) }

// An extension reaches the host (and port) of the request it is handling, and
// hosts the user allowed or the project scope covers; nothing else.
func TestSendReachesOnlyAllowedHosts(t *testing.T) {
	target, targetHits := countingServer(t, nil)
	other, otherHits := countingServer(t, nil)

	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, sender)
	if got := trySend(t, x, target.URL+"/page", target.URL+"/other-path"); got != "ok:200" || atomic.LoadInt32(targetHits) != 1 {
		t.Fatalf("send to the host being handled: %q", got)
	}
	for _, to := range []string{other.URL + "/", asLocalhost(other.URL) + "/", asLocalhost(target.URL) + "/"} {
		if got := trySend(t, x, target.URL+"/page", to); !strings.HasPrefix(got, "err:") || !strings.Contains(got, "not allowed") {
			t.Errorf("send to %s while handling %s: %q, want it refused", to, target.URL, got)
		}
	}
	if n := atomic.LoadInt32(otherHits); n != 0 {
		t.Fatalf("refused sends reached another host %d time(s)", n)
	}
	if n := atomic.LoadInt32(targetHits); n != 1 {
		t.Fatalf("the handled host saw %d requests, want 1 (another spelling is another host)", n)
	}

	allowed, _ := newTestEngine(t, Config{AllowedHosts: []string{"LocalHost."}})
	if got := trySend(t, mustLoad(t, allowed, sender), target.URL+"/", asLocalhost(other.URL)+"/"); got != "ok:200" {
		t.Errorf("send to a host on the allowed list: %q", got)
	}
	inScope := func(r *http.Request) bool { return r.URL.Host == strings.TrimPrefix(other.URL, "http://") }
	scoped, _ := newTestEngine(t, Config{InScope: inScope})
	if got := trySend(t, mustLoad(t, scoped, sender), target.URL+"/", other.URL+"/"); got != "ok:200" {
		t.Errorf("send to a host in the project scope: %q", got)
	}
	if n := atomic.LoadInt32(otherHits); n != 2 {
		t.Fatalf("allowed sends reached the other host %d time(s), want 2", n)
	}
}

// Hetty's own address is never reachable, whatever is allowed and whatever
// name is used: on this machine its admin API needs no token.
func TestSendNeverReachesHetty(t *testing.T) {
	hetty, hettyHits := countingServer(t, nil)
	addr := strings.TrimPrefix(hetty.URL, "http://")
	e, _ := newTestEngine(t, Config{HettyAddr: addr, AllowedHosts: []string{"127.0.0.1", "localhost"}})
	x := mustLoad(t, e, sender)
	for _, to := range []string{hetty.URL + "/api/", asLocalhost(hetty.URL) + "/api/"} {
		if got := trySend(t, x, hetty.URL+"/", to); !strings.HasPrefix(got, "err:") {
			t.Errorf("send to Hetty at %s: %q, want it refused", to, got)
		}
	}
	if n := atomic.LoadInt32(hettyHits); n != 0 {
		t.Fatalf("an extension reached Hetty's own address %d time(s)", n)
	}
}

// A redirect cannot take a send somewhere it may not go.
func TestSendRedirectsAreChecked(t *testing.T) {
	other, otherHits := countingServer(t, nil)
	bouncer, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, asLocalhost(other.URL)+"/landing", http.StatusFound)
	})
	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, sender)
	if got := trySend(t, x, bouncer.URL+"/", bouncer.URL+"/go"); !strings.Contains(got, "redirect refused") {
		t.Errorf("a redirect off the allowed hosts: %q, want it refused", got)
	}
	if n := atomic.LoadInt32(otherHits); n != 0 {
		t.Fatalf("a redirect reached another host %d time(s)", n)
	}
}

// With no request being handled (a payload function, or at load), only allowed
// hosts are reachable.
func TestSendWithoutARequestUsesTheAllowedHostsOnly(t *testing.T) {
	srv, hits := countingServer(t, nil)
	e, in := newTestEngine(t, Config{})
	mustLoad(t, e, `hetty.registerPayloadProcessor({id: "p", process: function (to) {
  try { return "ok:" + hetty.send({url: to}).status; } catch (e) { return "err:" + e; } }});`)
	if got, _ := in.processors["ext:test:p"](srv.URL + "/"); !strings.HasPrefix(got, "err:") {
		t.Errorf("send from a payload processor: %q, want it refused", got)
	}
	if n := atomic.LoadInt32(hits); n != 0 {
		t.Fatalf("a refused send arrived %d time(s)", n)
	}
}

// A slow server cannot hold an extension call past its time limit.
func TestSendEndsWithTheCall(t *testing.T) {
	withCallLimits(t, 200*time.Millisecond, time.Second)
	release := make(chan struct{})
	slow, hits := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
	})
	defer close(release)
	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, sender)
	var got string
	within(t, "a send to a slow server", 2*time.Second, func() { got = trySend(t, x, slow.URL+"/", slow.URL+"/slow") })
	if atomic.LoadInt32(hits) != 1 {
		t.Fatalf("the slow server was never reached (%q), so this proved nothing", got)
	}
	if strings.HasPrefix(got, "ok:") {
		t.Fatalf("the send returned %q, want it cut off", got)
	}
}

func TestHettyPortGivenByName(t *testing.T) {
	p, err := newSendPolicy(Config{HettyAddr: ":http"})
	if err != nil || p.selfPort != "80" {
		t.Fatalf("Hetty's port from \":http\" = %q (%v), want 80", p.selfPort, err)
	}
}
