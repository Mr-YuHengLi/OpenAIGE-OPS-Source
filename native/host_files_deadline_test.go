package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type hostFileDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (r *hostFileDeadlineRecorder) SetReadDeadline(d time.Time) error {
	r.deadlines = append(r.deadlines, d)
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
