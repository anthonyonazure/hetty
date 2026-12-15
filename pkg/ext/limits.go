package ext

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime/metrics"
	"strconv"
	"strings"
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

	// The call, and turning whatever it returned or threw into plain text,
	// both run while the watchdog is still on: an error's text can come from
	// the script's own toString, which is more of its code.
	ext.callCtx = ctx
	err = runInert(ctx, fn)
	ext.callCtx = nil

	close(done)
	wg.Wait() // no Interrupt can arrive after this
	ext.vm.ClearInterrupt()
	if over != "" {
		ext.stopped = over
		ext.engine.logger.Errorw("Extension stopped: it went over its limit. It stays off until extensions are reloaded.",
			"ext", ext.name, "limit", over)
		return &limitError{what: over}
	}
	return err
}

// runInert runs fn and returns any error or panic as plain text, so nothing
// handed back can run more of the script later.
func runInert(ctx context.Context, fn func(ctx context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = inertError(r)
		}
	}()
	if e := fn(ctx); e != nil {
		return inertError(e)
	}
	return nil
}

// inertError describes v (an error, a panic value or a thrown JavaScript
// value) as plain text, at most 1 KB.
func inertError(v interface{}) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("extension error")
		}
	}()
	var msg string
	switch x := v.(type) {
	case *goja.InterruptedError:
		msg = "interrupted"
	case error:
		msg = x.Error()
	default:
		msg = fmt.Sprint(x)
	}
	return errors.New("extension error: " + clipString(msg, 1<<10))
}

// limitBuiltins puts a size check in front of built-ins that build a large
// string or array in a single step, which no interrupt can stop part way.
//
// Each reads its inputs exactly once, so a value that changes between reads
// (a getter, a toString) cannot pass the check at one size and run at another.
// repeat, padStart and padEnd convert their inputs to plain values, check, and
// hand those to the original; join and fill are done here, counting the real
// result as they go.
func limitBuiltins(vm *goja.Runtime) {
	tooBig := func(name string) {
		panic(vm.NewTypeError(fmt.Sprintf("%s: the result would be over %d, the extension size limit", name, maxBuiltResult)))
	}
	over := func(n float64) bool { return n > float64(maxBuiltResult) || math.IsNaN(n) }
	proto := func(name string) *goja.Object {
		return vm.Get(name).ToObject(vm).Get("prototype").ToObject(vm)
	}
	thisString := func(name string, this goja.Value) string {
		if goja.IsUndefined(this) || goja.IsNull(this) {
			panic(vm.NewTypeError("String.prototype." + name + " called on null or undefined"))
		}
		return this.String()
	}

	str := proto("String")
	if orig, ok := goja.AssertFunction(str.Get("repeat")); ok {
		_ = str.Set("repeat", func(call goja.FunctionCall) goja.Value {
			s := thisString("repeat", call.This)
			n := call.Argument(0).ToFloat()
			if over(float64(len(s)) * n) {
				tooBig("repeat")
			}
			v, err := orig(vm.ToValue(s), vm.ToValue(n))
			if err != nil {
				panic(err)
			}
			return v
		})
	}
	for _, name := range []string{"padStart", "padEnd"} {
		name := name
		orig, ok := goja.AssertFunction(str.Get(name))
		if !ok {
			continue
		}
		_ = str.Set(name, func(call goja.FunctionCall) goja.Value {
			s := thisString(name, call.This)
			target := call.Argument(0).ToFloat()
			args := []goja.Value{vm.ToValue(target)}
			if pad := call.Argument(1); !goja.IsUndefined(pad) {
				args = append(args, vm.ToValue(pad.String()))
			}
			if over(target) {
				tooBig(name)
			}
			v, err := orig(vm.ToValue(s), args...)
			if err != nil {
				panic(err)
			}
			return v
		})
	}

	arr := proto("Array")
	length := func(o *goja.Object) int64 {
		n := o.Get("length")
		if n == nil {
			return 0
		}
		l := n.ToFloat()
		if math.IsNaN(l) || l <= 0 {
			return 0
		}
		return int64(math.Min(l, 1<<53-1))
	}
	// relative turns a start or end argument into an index (as the spec does).
	relative := func(v goja.Value, n, def int64) int64 {
		if goja.IsUndefined(v) {
			return def
		}
		r := v.ToFloat()
		switch {
		case math.IsNaN(r):
			return 0
		case r < 0:
			return int64(math.Max(float64(n)+math.Max(r, -1<<62), 0))
		default:
			return int64(math.Min(r, float64(n)))
		}
	}
	_ = arr.Set("fill", func(call goja.FunctionCall) goja.Value {
		o := call.This.ToObject(vm)
		n := length(o)
		value := call.Argument(0)
		start, end := relative(call.Argument(1), n, 0), relative(call.Argument(2), n, n)
		if over(float64(end - start)) {
			tooBig("fill")
		}
		for i := start; i < end; i++ {
			if err := o.Set(strconv.FormatInt(i, 10), value); err != nil {
				panic(err)
			}
		}
		return o
	})
	joining := map[*goja.Object]bool{} // arrays being joined, so a cycle gives ""
	_ = arr.Set("join", func(call goja.FunctionCall) goja.Value {
		o := call.This.ToObject(vm)
		if joining[o] {
			return vm.ToValue("")
		}
		n := length(o)
		sep := ","
		if s := call.Argument(0); !goja.IsUndefined(s) {
			sep = s.String()
		}
		if over(float64(n)) || (n > 0 && over(float64(n-1)*float64(len(sep)))) {
			tooBig("join")
		}
		joining[o] = true
		defer delete(joining, o)
		var b strings.Builder
		for i := int64(0); i < n; i++ {
			if i > 0 {
				b.WriteString(sep)
			}
			if v := o.Get(strconv.FormatInt(i, 10)); v != nil && !goja.IsUndefined(v) && !goja.IsNull(v) {
				b.WriteString(v.String())
			}
			if over(float64(b.Len())) {
				tooBig("join")
			}
		}
		return vm.ToValue(b.String())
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
