package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQAAuthorizedUploadStillReachesWorker(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("worker interpreter unavailable")
	}
	a := uploadFixtureConsole(false)
	worker := filepath.Join(t.TempDir(), "worker.py")
	code := "import json,sys\ncontent=sys.stdin.buffer.read()\nprint(json.dumps({'op': sys.argv[2], 'received': len(content)}))\n"
	if err := os.WriteFile(worker, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"deploy", "blockput"} {
		const data = "{}"
		r := uploadFixtureRequest(op, localOwnerCSRF, true, strings.NewReader(data))
		if op == "blockput" {
			r.Header.Set("X-Ops-Hash", sumHex([]byte(data)))
		}
		w := httptest.NewRecorder()
		a.servePanel(w, r, "", worker)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), op) {
			t.Fatalf("%s: status=%d body=%s", op, w.Code, w.Body.String())
		}
		if len(a.slots) != 0 || len(uploadLanes) != 0 {
			t.Fatal("successful request did not return its slot")
		}
	}
}
