package main

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
)

type workerResponseWriterFixture struct {
	*httptest.ResponseRecorder
	write func([]byte) (int, error)
}

func (w workerResponseWriterFixture) Write(b []byte) (int, error) {
	return w.write(b)
}

func TestWriteWorkerResponsePreservesBodyAndStatus(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{200, "true"},
		{200, "[{\"name\":\"example\"}]"},
		{400, "{\"error\":null}"},
	} {
		w := httptest.NewRecorder()
		writeWorkerResponse(w, tc.status, []byte(tc.body))
		if w.Code != tc.status || w.Body.String() != tc.body ||
			w.Header().Get("Content-Type") != "application/json; charset=utf-8" {
			t.Fatal("worker wire response was unexpectedly re-encoded or replaced")
		}
	}
}

func TestWriteWorkerResponseReportsOnlyFixedIOEvent(t *testing.T) {
	var capture bytes.Buffer
	logger := log.Writer()
	log.SetOutput(&capture)
	defer log.SetOutput(logger)
	oldMinute := workerResponseWriteFailure.minute.Load()
	defer workerResponseWriteFailure.minute.Store(oldMinute)
	for _, write := range []func([]byte) (int, error){
		func(_ []byte) (int, error) { return 0, errors.New("private diagnostic fixture") },
		func(b []byte) (int, error) { return len(b) - 1, nil },
	} {
		workerResponseWriteFailure.minute.Store(0)
		capture.Reset()
		w := workerResponseWriterFixture{httptest.NewRecorder(), write}
		writeWorkerResponse(w, http.StatusOK, []byte("{\"data\":\"private receipt fixture\"}"))
		if w.Code != http.StatusOK ||
			!bytes.Contains(capture.Bytes(), []byte("io_failure event=worker_response_write")) ||
			bytes.Contains(capture.Bytes(), []byte("private")) {
			t.Fatal("worker write failure must log only its fixed event and leave status intact")
		}
	}
}
