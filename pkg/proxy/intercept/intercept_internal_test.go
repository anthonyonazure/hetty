package intercept

import (
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/oklog/ulid"

	"github.com/dstotijn/hetty/pkg/log"
)

// A request or response that is still registered but already done (its
// intercepting goroutine has stopped waiting) refuses modification with
// ErrRequestDone. Set up directly so the result does not depend on timing.
func TestModifyDoneItemReturnsErrRequestDone(t *testing.T) {
	svc := NewService(Config{Logger: log.NewNopLogger(), RequestsEnabled: true, ResponsesEnabled: true})
	id := ulid.MustNew(ulid.Timestamp(time.Now()), rand.Reader)
	done := make(chan struct{})
	close(done)
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)

	svc.reqMu.Lock()
	svc.requests[id] = Request{req: req, ch: make(chan *http.Request), done: done}
	svc.reqMu.Unlock()
	if err := svc.ModifyRequest(id, req.Clone(req.Context()), nil); !errors.Is(err, ErrRequestDone) {
		t.Fatalf("ModifyRequest on a done request: got %v, want ErrRequestDone", err)
	}

	res := &http.Response{Request: req, Header: http.Header{}}
	svc.resMu.Lock()
	svc.responses[id] = Response{res: res, ch: make(chan *http.Response), done: done}
	svc.resMu.Unlock()
	if err := svc.ModifyResponse(id, &http.Response{Header: http.Header{}}); !errors.Is(err, ErrRequestDone) {
		t.Fatalf("ModifyResponse on a done response: got %v, want ErrRequestDone", err)
	}
}
