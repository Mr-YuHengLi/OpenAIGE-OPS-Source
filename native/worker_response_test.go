package main

import "testing"

func TestWorkerResponseHasError(t *testing.T) {
	for _, c := range []struct {
		body string
		want bool
	}{
		{`{"error":"failed"}`, true},
		{`{"error":null}`, true},
		{`{"error":""}`, true},
		{`true`, false},
		{` { "meta": 7, "error": "failed" } `, true},
		{`{"data":{"error":"detail"}}`, false},
		{`[{"error":"detail"}]`, false},
		{`{"ok":true}`, false},
	} {
		if got := workerResponseHasError([]byte(c.body)); got != c.want {
			t.Errorf("workerResponseHasError(%s) = %v, want %v", c.body, got, c.want)
		}
	}
}
