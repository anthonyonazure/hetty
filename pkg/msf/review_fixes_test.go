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

// Nested collections can each claim the same remaining input; memory must
// stay proportional to what is actually decoded, not to the claims.
func TestDecodeBoundsNestedClaimsTogether(t *testing.T) {
	const size = 256 << 10
	var in []byte
	for level := 0; level < 60; level++ {
		n := size - 5*level - 5
		in = append(in, 0xdd, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	in = append(in, bytes.Repeat([]byte{0xc0}, size-len(in))...)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := mpDecode(in)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("nested collections declaring far more entries than the reply holds were accepted")
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 50<<20 {
		t.Fatalf("a %d KiB reply made the decoder allocate %d MiB", size>>10, grew>>20)
	}

	// A valid reply nested exactly to the limit still decodes.
	ok := append(bytes.Repeat([]byte{0x91}, maxDepth), 0xc0)
	if _, err := mpDecode(ok); err != nil {
		t.Fatalf("valid reply at the nesting limit refused: %v", err)
	}
}

// Each layer, tested directly.
func TestDecoderLayers(t *testing.T) {
	d := &decoder{data: []byte{1, 2, 3}}
	if d.enter(10, 1) == nil {
		t.Error("a 10-entry claim with 3 bytes left was accepted")
	}
	if err := d.enter(1, 2); err != nil {
		t.Errorf("a 1-entry map claim needing 2 bytes with 3 left was refused: %v", err)
	}
	if initialCap(10_000_000) > 1024 || initialCap(5) != 5 {
		t.Errorf("initialCap(10,000,000) = %d, initialCap(5) = %d", initialCap(10_000_000), initialCap(5))
	}
}
