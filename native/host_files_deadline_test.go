package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type hostFileDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
	failSetup bool
	failReset bool
}

func (r *hostFileDeadlineRecorder) SetReadDeadline(d time.Time) error {
	r.deadlines = append(r.deadlines, d)
	if d.IsZero() && r.failReset || !d.IsZero() && r.failSetup {
		return errors.New("synthetic deadline error")
	}
	return nil
}

func TestHostFileRequestSetsAndClearsDeadline(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://ops.example.test", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	recorder := &hostFileDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	(&nativePortal{}).agentFiles(recorder, req, "synthetic")
	if len(recorder.deadlines) != 2 || recorder.deadlines[0].IsZero() || !recorder.deadlines[1].IsZero() {
		t.Fatalf("expected a bounded read followed by deadline reset, got %v", recorder.deadlines)
	}
}

type hostFileReadCounter struct {
	io.ReadCloser
	reads int
}

func (c *hostFileReadCounter) Read(b []byte) (int, error) {
	c.reads++
	return c.ReadCloser.Read(b)
}

func TestHostFileDeadlineFailureFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		failSetup bool
		failReset bool
		wantReads bool
		wantCalls int
	}{
		{name: "setup", failSetup: true, wantCalls: 1},
		{name: "reset", failReset: true, wantReads: true, wantCalls: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "https://ops.example.test", strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			body := &hostFileReadCounter{ReadCloser: req.Body}
			req.Body = body
			rec := &hostFileDeadlineRecorder{ResponseRecorder: httptest.NewRecorder(), failSetup: tc.failSetup, failReset: tc.failReset}
			(&nativePortal{}).agentFiles(rec, req, "synthetic")
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d; want 503", rec.Code)
			}
			if len(rec.deadlines) != tc.wantCalls || (body.reads > 0) != tc.wantReads {
				t.Fatalf("deadline calls = %d, body reads = %d", len(rec.deadlines), body.reads)
			}
		})
	}
}
