package main

import (
	"errors"
	"os/exec"
)

var errWorkerStdoutLimit = errors.New("worker stdout exceeds receipt limit")

const (
	workerMetadataStdoutMax = 32 << 20
	workerInlineStdoutMax   = 20 << 20
	workerReceiptStdoutMax  = 64 << 10
)

func apiWorkerStdoutLimit(op string) int {
	switch op {
	case "read", "download", "exportsite", "exportdb":
		// Python asfile allows 12 MiB raw, at most 16 MiB after base64.
		// Keep headroom for the JSON envelope and escaped file name.
		return workerInlineStdoutMax
	case "fileticket", "dbticket", "sealbackup", "blockput", "blockcheck":
		// File/database/backup bytes travel separately; these are tickets
		// or fixed-size digests only, not the underlying big objects.
		return workerReceiptStdoutMax
	case "put", "mkdir", "remove", "move", "copy", "deploy", "site", "importdb":
		// These mutations return a Boolean, a short audit warning, or a
		// batch receipt with a release ID and counts, not the uploaded data.
		return workerReceiptStdoutMax
	default:
		return workerMetadataStdoutMax
	}
}

type workerStdoutBuffer struct {
	data     []byte
	limit    int
	overflow bool
}

func (b *workerStdoutBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := b.limit - len(b.data)
	if n > remaining {
		b.overflow = true
		p = p[:remaining]
	}
	used := len(b.data) + len(p)
	if used > cap(b.data) {
		// Grow on demand; the retained output slice never allocates a
		// backing capacity above the operation's protocol ceiling.
		next := make([]byte, len(b.data), min(b.limit, max(used, cap(b.data)*2)))
		copy(next, b.data)
		b.data = next
	}
	b.data = append(b.data, p...)
	// Continue draining without allocation. Closing the pipe on overflow could
	// interrupt a mutation that has not finished; the caller rejects its receipt.
	return n, nil
}

// runWorkerStdout captures only the worker protocol. Run (unlike Output)
// leaves an unset Stderr attached to the null device; no private diagnostics
// are retained. Callers still own the executable, args, env, context and wait policy.
func runWorkerStdout(cmd *exec.Cmd, limit int) ([]byte, error) {
	if limit <= 0 || limit > workerMetadataStdoutMax {
		return nil, errWorkerStdoutLimit
	}
	out := workerStdoutBuffer{limit: limit}
	cmd.Stdout = &out
	cmd.Stderr = nil
	err := cmd.Run()
	if out.overflow {
		return nil, errWorkerStdoutLimit
	}
	return out.data, err
}
