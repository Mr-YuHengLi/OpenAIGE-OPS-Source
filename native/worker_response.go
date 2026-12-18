package main

import (
	"encoding/json"
	"net/http"
)

// A worker error is marked by the presence of a top-level error member,
// regardless of its value or ordering. Do not treat an empty or null error as
// success. Worker successes may intentionally be arrays or booleans.
func workerResponseHasError(out []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(out, &fields) != nil {
		return false
	}
	_, exists := fields["error"]
	return exists
}

func writeWorkerResponse(w http.ResponseWriter, status int, out []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if n, err := w.Write(out); err != nil || n != len(out) {
		// The status has already been sent. Do not attempt a second response.
		workerResponseWriteFailure.report("worker_response_write")
	}
}

var workerResponseWriteFailure boundedIOEvent
