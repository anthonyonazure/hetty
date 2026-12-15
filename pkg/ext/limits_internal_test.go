package ext

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dstotijn/hetty/pkg/scan"
)

// withCallLimits runs a test with a short call time limit.
func withCallLimits(t *testing.T, call, load time.Duration) {
	t.Helper()
	savedCall, savedLoad := callTimeout, loadTimeout
	callTimeout, loadTimeout = call, load
	t.Cleanup(func() { callTimeout, loadTimeout = savedCall, savedLoad })
}

type stubIntruder struct {
	processors map[string]func(string) (string, error)
	generators map[string]func() ([]string, error)
}

func (s *stubIntruder) RegisterProcessor(id string, fn func(string) (string, error)) {
	s.processors[id] = fn
}

func (s *stubIntruder) RegisterGenerator(id string, fn func() ([]string, error)) {
	s.generators[id] = fn
}

func newTestEngine(t *testing.T, cfg Config) (*Engine, *stubIntruder) {
	t.Helper()
	in := &stubIntruder{processors: map[string]func(string) (string, error){}, generators: map[string]func() ([]string, error){}}
	cfg.Intruder = in
	cfg.Store = NewStore()
	return NewEngine(cfg), in
}

func loadSource(t *testing.T, e *Engine, src string) (*Extension, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.js")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return e.load(path)
}

func mustLoad(t *testing.T, e *Engine, src string) *Extension {
	t.Helper()
	x, err := loadSource(t, e, src)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return x
}

func testRequest(raw string) *scan.RequestTemplate {
	u, _ := url.Parse(raw)
	return &scan.RequestTemplate{Method: http.MethodGet, URL: u, Header: http.Header{}}
}

func testResponse() *scan.Response {
	return &scan.Response{StatusCode: 200, Header: http.Header{}, Body: []byte("ok")}
}

// within fails the test if fn takes longer than d.
func within(t *testing.T, what string, d time.Duration, fn func()) {
	t.Helper()
	start := time.Now()
	fn()
	if took := time.Since(start); took > d {
		t.Fatalf("%s took %v, want under %v", what, took, d)
	}
}

const loop = "while (true) {}"

// An endless loop is stopped wherever extension code runs, the extension is
// then switched off, and later calls return at once instead of waiting out
// the limit again.
func TestEndlessLoopsAreStoppedEverywhere(t *testing.T) {
	withCallLimits(t, 100*time.Millisecond, 200*time.Millisecond)
	e, in := newTestEngine(t, Config{})

	within(t, "loading", 2*time.Second, func() {
		if _, err := loadSource(t, e, loop); err == nil || !strings.Contains(err.Error(), "time limit") {
			t.Errorf("an extension looping at load: %v, want a time limit error", err)
		}
	})

	cases := map[string]struct {
		src  string
		call func(x *Extension)
	}{
		"request hook": {`hetty.on("request", function () { ` + loop + ` });`, func(x *Extension) {
			x.runRequestHooks(testRequest("http://127.0.0.1/"))
		}},
		"response hook": {`hetty.on("response", function () { ` + loop + ` });`, func(x *Extension) {
			x.runResponseHooks(testRequest("http://127.0.0.1/"), testResponse())
		}},
		"passive check": {`hetty.registerPassiveCheck({id: "p", name: "p", run: function () { ` + loop + ` }});`, func(x *Extension) {
			x.passiveChecks[0].Check(testRequest("http://127.0.0.1/"), testResponse())
		}},
		"active check": {`hetty.registerActiveCheck({id: "a", name: "a", payloads: ["x"], detect: function () { ` + loop + ` }});`, func(x *Extension) {
			c := x.activeChecks[0].(*jsActiveCheck)
			c.callDetect(c.detect, nil, "x", testResponse(), testResponse())
		}},
		"action": {`hetty.registerAction({id: "act", name: "act", run: function () { ` + loop + ` }});`, func(x *Extension) {
			_, _ = x.runAction(x.actions[0], ActionRequest{Method: "GET", URL: "http://127.0.0.1/"})
		}},
		"payload processor": {`hetty.registerPayloadProcessor({id: "proc", process: function () { ` + loop + ` }});`, func(*Extension) {
			_, _ = in.processors["ext:test:proc"]("x")
		}},
		"payload generator": {`hetty.registerPayloadGenerator({id: "gen", generate: function () { ` + loop + ` }});`, func(*Extension) {
			_, _ = in.generators["ext:test:gen"]()
		}},
		"value read back": {`hetty.on("request", function (req) { Object.defineProperty(req, "body", {get: function () { ` + loop + ` }}); });`, func(x *Extension) {
			x.runRequestHooks(testRequest("http://127.0.0.1/"))
		}},
	}
	for name, c := range cases {
		x := mustLoad(t, e, c.src)
		within(t, name, 2*time.Second, func() { c.call(x) })
		if x.info().Stopped != "time" {
			t.Errorf("%s: the extension was not stopped (stopped=%q)", name, x.info().Stopped)
		}
		within(t, name+" once stopped", 50*time.Millisecond, func() { c.call(x) })
	}
}

// A request hook stopped part way leaves the request as it was.
func TestStoppedHookChangesNothing(t *testing.T) {
	withCallLimits(t, 100*time.Millisecond, time.Second)
	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, `hetty.on("request", function (req) { req.method = "DELETE"; `+loop+` });`)
	rt := testRequest("http://127.0.0.1/")
	if x.runRequestHooks(rt) || rt.Method != http.MethodGet {
		t.Fatalf("a stopped hook changed the request (method %q)", rt.Method)
	}
}

// Endless recursion stops at the call depth limit, at once.
func TestDeepRecursionIsRefused(t *testing.T) {
	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, `var depth = 0;
function f(n) { depth = n; return f(n + 1) + 1; }
hetty.on("request", function () { f(0); });`)
	within(t, "recursion", 2*time.Second, func() { x.runRequestHooks(testRequest("http://127.0.0.1/")) })
	x.mu.Lock()
	depth := x.vm.Get("depth").ToInteger()
	x.mu.Unlock()
	if depth == 0 || depth > int64(maxCallDepth) {
		t.Fatalf("recursion reached depth %d, want it stopped by %d", depth, maxCallDepth)
	}
}

// Heap growth during a call stops the extension. The heap reading is faked so
// the test does not have to allocate.
func TestHeapGrowthStopsTheExtension(t *testing.T) {
	withCallLimits(t, 10*time.Second, 10*time.Second)
	var reads int64
	saved := heapBytes
	heapBytes = func() uint64 {
		if atomic.AddInt64(&reads, 1) == 1 {
			return 1 << 30 // when the call starts
		}
		return 1<<30 + heapBudget + 1
	}
	t.Cleanup(func() { heapBytes = saved })

	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, `hetty.on("request", function () { var a = []; while (true) { a.push({}); } });`)
	atomic.StoreInt64(&reads, 0)
	within(t, "a growing hook", 2*time.Second, func() { x.runRequestHooks(testRequest("http://127.0.0.1/")) })
	if x.info().Stopped != "memory" {
		t.Fatalf("the extension was not stopped for memory (stopped=%q)", x.info().Stopped)
	}
}

// Built-ins that build a large string or array in one step (which no interrupt
// can stop part way) refuse results over the size limit; ordinary use works.
func TestOneStepBuiltinsAreSizeLimited(t *testing.T) {
	saved := maxBuiltResult
	maxBuiltResult = 1 << 20
	t.Cleanup(func() { maxBuiltResult = saved })
	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, `var results = {};
function attempt(name, fn) { try { fn(); results[name] = "built"; } catch (e) { results[name] = String(e); } }
hetty.on("request", function () {
  // Over the 1 MiB test limit, yet small enough to be harmless if the
  // checks were missing.
  attempt("repeat", function () { "abc".repeat(1e6); });
  attempt("padStart", function () { "".padStart(2e6); });
  attempt("padEnd", function () { "".padEnd(2e6, "x"); });
  attempt("fill", function () { new Array(2e6).fill(0); });
  attempt("join", function () { new Array(2e6).join("xx"); });
  attempt("small", function () { if ("ab".repeat(3) !== "ababab" || [1,2].join("-") !== "1-2" || "7".padStart(3, "0") !== "007") throw "wrong"; });
});`)
	within(t, "one-step built-ins", 2*time.Second, func() { x.runRequestHooks(testRequest("http://127.0.0.1/")) })
	x.mu.Lock()
	results := x.vm.Get("results").Export().(map[string]interface{})
	x.mu.Unlock()
	for _, name := range []string{"repeat", "padStart", "padEnd", "fill", "join"} {
		if r, _ := results[name].(string); !strings.Contains(r, "size limit") {
			t.Errorf("%s: %q, want a size limit error", name, r)
		}
	}
	if results["small"] != "built" {
		t.Errorf("ordinary use of the built-ins failed: %v", results["small"])
	}
}

// One extension cannot fill Hetty's store (saved in the database).
func TestStoreIsLimited(t *testing.T) {
	savedKeys, savedBytes := maxStoreKeys, maxStoreBytes
	maxStoreKeys, maxStoreBytes = 10, 1000
	t.Cleanup(func() { maxStoreKeys, maxStoreBytes = savedKeys, savedBytes })
	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, `var keysErr = "", sizeErr = "";
try { for (var i = 0; i < 100; i++) hetty.store.set("k" + i, "v"); } catch (e) { keysErr = String(e); }
try { hetty.store.set("k0", "x".repeat(5000)); } catch (e) { sizeErr = String(e); }
hetty.store.set("k1", "replaced");`)
	x.mu.Lock()
	keysErr, sizeErr := x.vm.Get("keysErr").String(), x.vm.Get("sizeErr").String()
	x.mu.Unlock()
	if !strings.Contains(keysErr, "full") || !strings.Contains(sizeErr, "bytes") {
		t.Fatalf("store limits not enforced: %q, %q", keysErr, sizeErr)
	}
	if n := len(e.store.Keys("test")); n > 10 {
		t.Fatalf("store holds %d keys, want at most 10", n)
	}
	if v, _ := e.store.Get("test", "k1"); v != "replaced" {
		t.Fatalf("replacing a value within the limits failed: %q", v)
	}
}
