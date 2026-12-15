package msf

import (
	"bytes"
	"runtime"
	"testing"
)

// A few bytes claiming a huge collection must not make the decoder allocate
// for the claimed size.
func TestDecodeDoesNotTrustCollectionLengths(t *testing.T) {
	inputs := map[string][]byte{
		"array32": {0xdd, 0x00, 0x98, 0x96, 0x80}, // 10,000,000 elements, none present
		"map32":   {0xdf, 0x00, 0x98, 0x96, 0x80},
	}
	for name, in := range inputs {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := mpDecode(in)
		runtime.ReadMemStats(&after)
		if err == nil {
			t.Errorf("%s: truncated input decoded without error", name)
		}
		if grew := after.TotalAlloc - before.TotalAlloc; grew > 1<<20 {
			t.Errorf("%s: 5 input bytes made the decoder allocate %d MiB", name, grew>>20)
		}
	}
}

// Deeply nested input must be refused rather than recursed into (very deep
// nesting can exhaust the goroutine stack and crash the process).
func TestDecodeLimitsNesting(t *testing.T) {
	in := append(bytes.Repeat([]byte{0x91}, 100000), 0xc0) // 100k nested one-element arrays
	if _, err := mpDecode(in); err == nil {
		t.Fatal("100,000 levels of nesting decoded without error")
	}
}
