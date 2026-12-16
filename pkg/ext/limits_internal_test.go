package ext

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

// stubIntruder locks the way Intruder does: registering takes the write lock,
// and running generators holds the read lock while they run.
type stubIntruder struct {
	mu         sync.RWMutex
	processors map[string]func(string) (string, error)
	generators map[string]func() ([]string, error)
	jitter     bool // pause a random moment before registering, as a busy system might
}

func (s *stubIntruder) RegisterProcessor(id string, fn func(string) (string, error)) {
	if s.jitter {
		time.Sleep(time.Duration(rand.Intn(2000)) * time.Microsecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.processors[id] = fn
}

func (s *stubIntruder) RegisterGenerator(id string, fn func() ([]string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generators[id] = fn
}

func (s *stubIntruder) processor(id string) func(string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.processors[id]
}

func (s *stubIntruder) count() (int, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.processors), len(s.generators)
}

// runGenerator runs a generator holding the read lock, as Intruder's
// expandGenerators does.
func (s *stubIntruder) runGenerator(id string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.generators[id]()
}

// waitForProcessor waits for a registration handed over in the background.
func (s *stubIntruder) waitForProcessor(t *testing.T, id string) func(string) (string, error) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p := s.processor(id); p != nil {
			return p
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil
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
			_, _ = in.processor("ext:test:proc")("x")
		}},
		"payload generator": {`hetty.registerPayloadGenerator({id: "gen", generate: function () { ` + loop + ` }});`, func(*Extension) {
			_, _ = in.runGenerator("ext:test:gen")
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

	// Reading the changes back can run the script too; one that fails part
	// way through the read leaves the request (shared with later extensions)
	// untouched.
	y := mustLoad(t, e, `hetty.on("request", function (req) {
  req.method = "DELETE";
  Object.defineProperty(req, "body", {get: function () { throw new Error("no body for you"); }});
});`)
	rt = testRequest("http://127.0.0.1/")
	if y.runRequestHooks(rt) || rt.Method != http.MethodGet {
		t.Fatalf("a hook whose read-back failed changed the request (method %q)", rt.Method)
	}
}

// An interrupt that lands after a call has finished does not leak into the
// next call.
func TestLateInterruptDoesNotLeak(t *testing.T) {
	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, `var runs = 0; hetty.on("request", function () { runs++; });`)
	x.mu.Lock()
	_ = x.guard(callTimeout, func(context.Context) error {
		x.vm.Interrupt("late") // as if the watchdog fired just as the call ended
		return nil
	})
	x.mu.Unlock()
	if !x.runRequestHooks(testRequest("http://127.0.0.1/")) {
		t.Fatal("the next call failed: a stale interrupt leaked into it")
	}
	x.mu.Lock()
	runs := x.vm.Get("runs").ToInteger()
	x.mu.Unlock()
	if runs != 1 {
		t.Fatalf("the hook ran %d times, want 1", runs)
	}
}

// Error text cannot run the script after the call has ended: it is made while
// the limits still apply.
func TestErrorTextIsMadeUnderTheLimits(t *testing.T) {
	withCallLimits(t, 100*time.Millisecond, time.Second)
	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, `hetty.registerAction({id: "a", name: "a", run: function () {
  throw {toString: function () { `+loop+` }};
}});`)
	var err error
	within(t, "an action whose error text loops", 2*time.Second, func() {
		_, err = x.runAction(x.actions[0], ActionRequest{URL: "http://127.0.0.1/"})
	})
	if err == nil {
		t.Fatal("the action reported success")
	}
	within(t, "formatting the returned error", 100*time.Millisecond, func() { _ = err.Error() })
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
	var reads, armed int64
	saved := heapBytes
	heapBytes = func() uint64 {
		if atomic.LoadInt64(&armed) == 0 || atomic.AddInt64(&reads, 1) == 1 {
			return 1 << 30 // before arming, and when the call starts
		}
		return 1<<30 + heapBudget + 1
	}
	t.Cleanup(func() { heapBytes = saved })

	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, `hetty.on("request", function () { var a = []; while (true) { a.push({}); } });`)
	atomic.StoreInt64(&armed, 1) // only the hook below sees the growth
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
  // join counts what the items really hold, not just how many there are.
  attempt("joinItems", function () { ["x".repeat(600000), "y".repeat(600000)].join(""); });
  // Separators after the last real item count too.
  attempt("joinTrailing", function () { ["x".repeat(900000)].concat(new Array(100)).join("y".repeat(2000)); });
  attempt("small", function () {
    if ("ab".repeat(3) !== "ababab" || [1, 2].join("-") !== "1-2" || [1, , null, 3].join() !== "1,,,3" ||
        "7".padStart(3, "0") !== "007" || "7".padEnd(3) !== "7  " || [0, 0, 0].fill(5, 1).join("") !== "055") throw "wrong";
    var cyclic = [1]; cyclic.push(cyclic); if (cyclic.join("-") !== "1-") throw "cycle";
    // Positions are truncated before counting from the end, as the spec says.
    if ([1, 2, 3].fill(9, -1.5).join("") !== "129") throw "fill position";
    // Nothing to pad: the filler is never read.
    var touched = false;
    if ("abc".padStart(2, {toString: function () { touched = true; return "x"; }}) !== "abc" || touched) throw "pad filler";
    if ("abc".padEnd(3.5, {toString: function () { touched = true; return "x"; }}) !== "abc" || touched) throw "pad fraction";
    // Unpaired surrogates survive.
    var lone = "\uD800";
    if (lone.repeat(2).charCodeAt(1) !== 0xD800 || lone.padEnd(2, lone).charCodeAt(1) !== 0xD800 ||
        [lone, lone].join("").charCodeAt(1) !== 0xD800) throw "surrogates";
  });
  // A value that changes between reads is read once: checked and used alike.
  var calls = 0;
  var shifty = {toString: function () { calls++; return calls === 1 ? "a" : "aaaa"; }};
  var r = String.prototype.repeat.call(shifty, 1e6);
  results.shiftyLength = r.length;
  var lengthReads = 0;
  var arrayLike = {get length() { lengthReads++; return lengthReads === 1 ? 10 : 2e6; }};
  Array.prototype.fill.call(arrayLike, 0);
  results.filledFar = arrayLike[1999999] === 0;
});`)
	within(t, "one-step built-ins", 2*time.Second, func() { x.runRequestHooks(testRequest("http://127.0.0.1/")) })
	x.mu.Lock()
	results := x.vm.Get("results").Export().(map[string]interface{})
	x.mu.Unlock()
	for _, name := range []string{"repeat", "padStart", "padEnd", "fill", "join", "joinItems", "joinTrailing"} {
		if r, _ := results[name].(string); !strings.Contains(r, "size limit") {
			t.Errorf("%s: %q, want a size limit error", name, r)
		}
	}
	if results["small"] != "built" {
		t.Errorf("ordinary use of the built-ins failed: %v", results["small"])
	}
	if n, _ := results["shiftyLength"].(int64); n != 1e6 {
		t.Errorf("repeat checked one value and used another: result length %v, want 1000000", results["shiftyLength"])
	}
	if results["filledFar"] == true {
		t.Error("fill checked one length and used another")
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

// Payload functions are handed to Intruder only once loading has succeeded:
// one from an extension that failed to load is never callable.
func TestPayloadFunctionsArePublishedAfterLoading(t *testing.T) {
	e, in := newTestEngine(t, Config{})
	if _, err := loadSource(t, e, `hetty.registerPayloadProcessor({id: "p", process: function (s) { return s; }});
hetty.registerPayloadGenerator({id: "g", generate: function () { return []; }});
throw new Error("broken extension");`); err == nil {
		t.Fatal("the broken extension loaded")
	}
	if np, ng := in.count(); np != 0 || ng != 0 {
		t.Fatalf("a failed load published %d processor(s) and %d generator(s)", np, ng)
	}
	mustLoad(t, e, `hetty.registerPayloadProcessor({id: "p", process: function (s) { return s + "!"; }});`)
	if got, err := in.processor("ext:test:p")("hi"); err != nil || got != "hi!" {
		t.Fatalf("a loaded processor: %q, %v", got, err)
	}
}

// A payload function registered after loading (from a hook, say) reaches
// Intruder at once rather than waiting forever.
func TestPayloadFunctionsRegisteredLaterArePublished(t *testing.T) {
	e, in := newTestEngine(t, Config{})
	x := mustLoad(t, e, `hetty.on("request", function () {
  hetty.registerPayloadProcessor({id: "late", process: function (s) { return s + "?"; }});
});`)
	x.runRequestHooks(testRequest("http://127.0.0.1/"))
	p := in.waitForProcessor(t, "ext:test:late")
	if p == nil {
		t.Fatal("a processor registered after loading never reached Intruder")
	}
	if got, err := p("x"); err != nil || got != "x?" {
		t.Fatalf("the late processor: %q, %v", got, err)
	}
}

// A generator that registers another payload function while Intruder runs it
// (holding its lock) does not deadlock Hetty.
func TestRegisteringFromAGeneratorDoesNotDeadlock(t *testing.T) {
	e, in := newTestEngine(t, Config{})
	mustLoad(t, e, `hetty.registerPayloadGenerator({id: "gen", generate: function () {
  hetty.registerPayloadProcessor({id: "fromgen", process: function (s) { return s; }});
  return ["a"];
}});`)
	done := make(chan error, 1)
	go func() {
		_, err := in.runGenerator("ext:test:gen")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the generator failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("deadlock: registering from a generator never returned")
	}
	if in.waitForProcessor(t, "ext:test:fromgen") == nil {
		t.Fatal("the processor registered from the generator never arrived")
	}
}

// Late registrations reach Intruder in the order they were made, so the most
// recent version of a payload function is the one in use.
func TestLateRegistrationsKeepTheirOrder(t *testing.T) {
	e, in := newTestEngine(t, Config{})
	in.jitter = true
	x := mustLoad(t, e, `hetty.on("request", function () {
  for (var i = 0; i < 50; i++) {
    (function (n) { hetty.registerPayloadProcessor({id: "p", process: function () { return String(n); }}); })(i);
  }
});`)
	x.runRequestHooks(testRequest("http://127.0.0.1/"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		x.mu.Lock()
		pending := x.publishing || len(x.publish) > 0
		x.mu.Unlock()
		if !pending {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // let any stragglers land
	if got, _ := in.processor("ext:test:p")(""); got != "49" {
		t.Fatalf("the processor in use is version %q, want the last one registered (49)", got)
	}
}

// fill counts array slots at what they cost in memory, and fill and join stop
// on their own once the call is over its limits (an interrupt cannot reach a
// loop running in Go).
func TestFillAndJoinStopWhenTheCallIsOver(t *testing.T) {
	saved := maxBuiltResult
	maxBuiltResult = 1 << 20
	t.Cleanup(func() { maxBuiltResult = saved })
	e, _ := newTestEngine(t, Config{})
	x := mustLoad(t, e, `var r = {};
try { new Array(100000).fill(0); r.bigFill = "built"; } catch (e) { r.bigFill = String(e); }
try { new Array(1000).fill(0); r.smallFill = "built"; } catch (e) { r.smallFill = String(e); }`)
	x.mu.Lock()
	r := x.vm.Get("r").Export().(map[string]interface{})
	x.mu.Unlock()
	if !strings.Contains(fmt.Sprint(r["bigFill"]), "size limit") || r["smallFill"] != "built" {
		t.Fatalf("fill item limit: %v", r)
	}

	// As if the watchdog had just fired: the call's context is over.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	x.mu.Lock()
	x.callCtx = ctx
	_, err := x.vm.RunString(`var o = {length: 50000}, a = new Array(50000), out = {};
try { Array.prototype.fill.call(o, 0); out.fill = "finished"; } catch (e) { out.fill = String(e); }
out.filled = Object.keys(o).length - 1;
try { a.join("x"); out.join = "finished"; } catch (e) { out.join = String(e); }`)
	out := x.vm.Get("out").Export().(map[string]interface{})
	x.callCtx = nil
	x.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fmt.Sprint(out["fill"]), "stopped") || !strings.Contains(fmt.Sprint(out["join"]), "stopped") {
		t.Fatalf("fill and join kept going after the call was over: %v", out)
	}
	if n, _ := out["filled"].(int64); n >= 50000 {
		t.Fatalf("fill wrote %d slots after the call was over", n)
	}
}
