package main

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWorkerLogsFixedFailureMetadata(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("worker interpreter unavailable")
	}
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })
	workerFailureNotice.Lock()
	workerFailureNotice.next = time.Time{}
	workerFailureNotice.count = 0
	workerFailureNotice.Unlock()
	t.Cleanup(func() {
		workerFailureNotice.Lock()
		workerFailureNotice.next = time.Time{}
		workerFailureNotice.count = 0
		workerFailureNotice.Unlock()
	})
	a := uploadFixtureConsole(false)
	worker := filepath.Join(t.TempDir(), "worker.py")
	code := "import sys\nprint('synthetic-worker-note', file=sys.stderr)\nsys.exit(23)\n"
	if err := os.WriteFile(worker, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		r := uploadFixtureRequest("deploy", localOwnerCSRF, true, strings.NewReader("{}"))
		w := httptest.NewRecorder()
		a.servePanel(w, r, "", worker)
		if w.Code != http.StatusInternalServerError || bytes.Contains(w.Body.Bytes(), []byte("synthetic-worker-note")) || len(a.slots) != 0 {
			t.Fatalf("unexpected status=%d or worker state", w.Code)
		}
	}
	if strings.Count(logs.String(), "panel_worker_failure") != 1 ||
		!strings.Contains(logs.String(), "reason=process_error exit_code=23") ||
		strings.Contains(logs.String(), "synthetic-worker-note") {
		t.Fatal("worker failure telemetry is missing, too frequent, or contains raw output")
	}
}
