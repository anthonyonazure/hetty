package ext

import (
	"context"
	"fmt"
	"math"
	"runtime/metrics"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dop251/goja"
)

// Extensions are JavaScript files you install, and they run inside Hetty.
// These limits keep one that misbehaves, by mistake or by design, from
// hanging Hetty or exhausting its memory. Where it may send requests is
// decided in send.go. Variables so tests can use small values.
var (
	// callTimeout bounds one call into an extension: a hook, check, action
	// or payload function, including any hetty.send it makes.
	callTimeout = 2 * time.Second
	// loadTimeout bounds running an extension's file when it loads.
	loadTimeout = 5 * time.Second
	// maxCallDepth bounds JavaScript recursion.
	maxCallDepth = 1000
	// heapBudget is how far Hetty's heap may grow during one call before the
	// extension is stopped. The JavaScript engine keeps no per-script memory
	// account, so this is measured for the whole process: approximate, and
	// checked every watchInterval.
	heapBudget uint64 = 256 << 20
	// watchInterval is how often a running call is checked.
	watchInterval = 5 * time.Millisecond
	// maxBuiltResult bounds the strings and arrays a single built-in call
	// (repeat, padStart, padEnd, join, fill) may produce: those build their
	// result in one step that no interrupt can stop.
	maxBuiltResult = 16 << 20

	// What passes between an extension and Hetty.
	maxLogLine    = 4 << 10 // bytes of one hetty.log line
	maxHistory    = 1000    // items hetty.history returns
	maxStoreBytes = 4 << 20 // bytes of keys and values in one extension's store
	maxStoreKeys  = 10000   // keys in one extension's store

	// heapBytes reads the size of Hetty's heap; tests replace it.
	heapBytes = func() uint64 {
		s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		metrics.Read(s)
		if s[0].Value.Kind() != metrics.KindUint64 {
			return 0
		}
		return s[0].Value.Uint64()
	}
)

// limitError reports that an extension went over a limit and was stopped.
type limitError struct{ what string }

func (e *limitError) Error() string {
	return "extension stopped: it went over its " + e.what + " limit; it stays off until extensions are reloaded"
}

// guard runs fn, which calls into ext's JavaScript, under the time and memory
// limits. ctx ends when the call must stop; hetty.send uses it. The caller
// holds ext.mu. An extension that goes over a limit is stopped and does
// nothing more until it is reloaded, so a stuck extension costs one timeout,
// not one per proxied request.
func (ext *Extension) guard(timeout time.Duration, fn func(ctx context.Context) error) (err error) {
	if ext.stopped != "" {
		return &limitError{what: ext.stopped}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var (
		over string
		wg   sync.WaitGroup
	)
	done := make(chan struct{})
	start := heapBytes()
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(watchInterval)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				over = "time"
				ext.vm.Interrupt(&limitError{what: over})
				return
			case <-tick.C:
				if heapBytes() > start+heapBudget {
					over = "memory"
					ext.vm.Interrupt(&limitError{what: over})
					cancel() // also abandons a hetty.send in progress
					return
				}
			}
		}
	}()

	// Cleanup runs however fn ends: reading a value the script returned can
	// run more of its code, which can throw (a Go panic here).
	defer func() {
		r := recover()
		ext.callCtx = nil
		close(done)
		wg.Wait() // no Interrupt can arrive after this
		ext.vm.ClearInterrupt()
		switch {
		case over != "":
			ext.stopped = over
			ext.engine.logger.Errorw("Extension stopped: it went over its limit. It stays off until extensions are reloaded.",
				"ext", ext.name, "limit", over)
			err = &limitError{what: over}
		case r != nil:
			err = fmt.Errorf("extension error: %v", r)
		}
	}()

	ext.callCtx = ctx
	return fn(ctx)
}

// limitBuiltins puts a size check in front of built-ins that build a large
// string or array in a single step, which no interrupt can stop part way.
func limitBuiltins(vm *goja.Runtime) {
	proto := func(name string) *goja.Object {
		return vm.Get(name).ToObject(vm).Get("prototype").ToObject(vm)
	}
	wrap := func(obj *goja.Object, name string, size func(call goja.FunctionCall) float64) {
		orig, ok := goja.AssertFunction(obj.Get(name))
		if !ok {
			return
		}
		_ = obj.Set(name, func(call goja.FunctionCall) goja.Value {
			if n := size(call); n > float64(maxBuiltResult) || math.IsNaN(n) {
				panic(vm.NewTypeError(fmt.Sprintf("%s: the result would be over %d, the extension size limit", name, maxBuiltResult)))
			}
			v, err := orig(call.This, call.Arguments...)
			if err != nil {
				panic(err)
			}
			return v
		})
	}
	strLen := func(v goja.Value) float64 { return float64(len(v.String())) }
	arrLen := func(v goja.Value) float64 {
		return float64(v.ToObject(vm).Get("length").ToInteger())
	}

	str := proto("String")
	wrap(str, "repeat", func(c goja.FunctionCall) float64 { return strLen(c.This) * c.Argument(0).ToFloat() })
	wrap(str, "padStart", func(c goja.FunctionCall) float64 { return c.Argument(0).ToFloat() })
	wrap(str, "padEnd", func(c goja.FunctionCall) float64 { return c.Argument(0).ToFloat() })

	arr := proto("Array")
	wrap(arr, "fill", func(c goja.FunctionCall) float64 { return arrLen(c.This) })
	wrap(arr, "join", func(c goja.FunctionCall) float64 {
		sep := 1.0
		if a := c.Argument(0); !goja.IsUndefined(a) {
			sep = strLen(a)
		}
		return arrLen(c.This) * math.Max(sep, 1)
	})
}

// clipString keeps at most max bytes of s, cut on a UTF-8 boundary, and
// marks the cut.
func clipString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + " [truncated]"
}
