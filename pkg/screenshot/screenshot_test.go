package screenshot

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDefaults(t *testing.T) {
	o := Options{}
	defaults(&o)
	if o.WaitMs != 1500 || o.Width != 1280 || o.Height != 800 || o.TimeoutMs != 30000 {
		t.Fatalf("unexpected defaults: %+v", o)
	}

	o2 := Options{WaitMs: 500, Width: 640, Height: 480, TimeoutMs: 5000}
	defaults(&o2)
	if o2.WaitMs != 500 || o2.Width != 640 {
		t.Fatalf("defaults should not override explicit values: %+v", o2)
	}
}

// A page being captured cannot make the browser reach another host on this
// machine, while its own host's assets still load.
func TestCaptureCannotReachOtherLocalHosts(t *testing.T) {
	if _, err := os.Stat("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"); err != nil {
		if _, err := exec.LookPath("google-chrome"); err != nil {
			t.Skip("SKIPPED: Chrome is not installed, so the browser was not tested")
		}
	}
	var otherHits, ownAsset int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&otherHits, 1)
	}))
	defer other.Close()
	otherBase := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/own.png" {
			atomic.AddInt32(&ownAsset, 1)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><img src="/own.png"><img src="` + otherBase + `/other.png">
<iframe src="` + otherBase + `/frame"></iframe><script>fetch("` + otherBase + `/api")</script></body></html>`))
	}))
	defer target.Close()

	res, err := Capture(context.Background(), target.URL+"/", Options{WaitMs: 500, TimeoutMs: 60000})
	if err != nil && strings.Contains(err.Error(), "No usable sandbox") {
		// Some Linux build machines refuse Chrome's sandbox; screenshots
		// cannot run there at all, with or without the scope filter.
		t.Skip("SKIPPED: Chrome cannot start here (the system refuses its sandbox), so the browser was not tested")
	}
	if err != nil {
		t.Fatal(err)
	}
	if res.Bytes == 0 || atomic.LoadInt32(&ownAsset) == 0 {
		t.Fatalf("the page did not render (%d bytes, own asset loaded %d times), so this proved nothing", res.Bytes, ownAsset)
	}
	if n := atomic.LoadInt32(&otherHits); n != 0 {
		t.Fatalf("the captured page made the browser reach another local host %d time(s)", n)
	}
}
