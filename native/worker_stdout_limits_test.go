package main

import (
	"encoding/base64"
	"errors"
	"os/exec"
	"testing"
)

func TestAPIWorkerStdoutEnvelopes(t *testing.T) {
	for _, op := range []string{"read", "download", "exportsite", "exportdb"} {
		if limit := apiWorkerStdoutLimit(op); limit != workerInlineStdoutMax || limit < base64.StdEncoding.EncodedLen(12<<20)+4096 {
			t.Errorf("%s would not accept the existing inline file envelope", op)
		}
	}
	for _, op := range []string{"fileticket", "dbticket", "sealbackup", "blockput", "blockcheck", "put", "mkdir", "remove", "move", "copy", "deploy", "site", "importdb"} {
		if limit := apiWorkerStdoutLimit(op); limit != workerReceiptStdoutMax {
			t.Errorf("%s needs only a bounded receipt, got %d", op, limit)
		}
	}
	for _, op := range []string{"overview", "query", "execute", "future-op"} {
		if limit := apiWorkerStdoutLimit(op); limit != workerMetadataStdoutMax {
			t.Errorf("%s missing default stdout ceiling, got %d", op, limit)
		}
	}
}

func TestWorkerStdoutBufferDrainsWithoutGrowingPastLimit(t *testing.T) {
	b := workerStdoutBuffer{limit: 7}
	for _, piece := range []string{"ok", " JSON", "more", "rest"} {
		if n, err := b.Write([]byte(piece)); n != len(piece) || err != nil {
			t.Fatalf("failed to drain worker output: n=%d, err=%v", n, err)
		}
	}
	if string(b.data) != "ok JSON" || cap(b.data) > b.limit || !b.overflow {
		t.Fatalf("output did not remain bounded")
	}
}

func TestRunWorkerStdoutRejectsMissingOrOutOfRangeLimit(t *testing.T) {
	for _, limit := range []int{-1, 0, workerMetadataStdoutMax + 1} {
		cmd := &exec.Cmd{}
		if out, err := runWorkerStdout(cmd, limit); out != nil || !errors.Is(err, errWorkerStdoutLimit) || cmd.Process != nil {
			t.Fatal("invalid protocol limit started a subprocess")
		}
	}
}
