package main

import "encoding/json"

// A worker error is marked by a top-level error member, regardless of key ordering.
func workerResponseHasError(out []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(out, &fields) != nil {
		return false
	}
	_, exists := fields["error"]
	return exists
}
