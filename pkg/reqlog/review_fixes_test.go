package reqlog

import (
	"bytes"
	"io"
	"net/http"
	"testing"
)

// The stored copy of a body is bounded, so one huge (or highly compressed)
// response cannot exceed what the database accepts and crash Hetty.
func TestLoggedBodiesAreBounded(t *testing.T) {
	big := bytes.Repeat([]byte("a"), 40<<20)
	res := &http.Response{Proto: "HTTP/1.1", StatusCode: 200, Status: "200 OK", Header: http.Header{},
		Body: io.NopCloser(bytes.NewReader(big))}
	rl, err := ParseHTTPResponse(res)
	if err != nil {
		t.Fatal(err)
	}
	if len(rl.Body) > 32<<20 {
		t.Fatalf("stored %d MiB of a %d MiB body", len(rl.Body)>>20, len(big)>>20)
	}
	if got := capLoggedBody([]byte("small")); string(got) != "small" {
		t.Fatalf("small body changed: %q", got)
	}
	if got := capLoggedBody(big); len(got) != 32<<20 {
		t.Fatalf("request body capped to %d bytes", len(got))
	}
}
