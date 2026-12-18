package main

import (
	"bytes"
	"errors"
	"os/exec"
)

var errWorkerStdoutLimit = errors.New("worker stdout exceeds receipt limit")

type workerStdoutBuffer struct {
	buf      bytes.Buffer
	limit    int // zero preserves an operation contract with no common limit
	overflow bool
}

func (b *workerStdoutBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.limit != 0 {
		remaining := b.limit - b.buf.Len()
		if n > remaining {
			b.overflow = true
			p = p[:remaining]
		}
	}
	_, _ = b.buf.Write(p)
	// Continue draining without allocation. Closing the pipe on overflow could
	// interrupt a mutation that has not finished; the caller rejects its receipt.
	return n, nil
}

// runWorkerStdout captures only the worker protocol. Run (unlike Output)
// leaves an unset Stderr attached to the null device; no private diagnostics
// are retained. Callers still own the executable, args, env, context and wait policy.
func runWorkerStdout(cmd *exec.Cmd, limit int) ([]byte, error) {
	if limit < 0 {
		return nil, errWorkerStdoutLimit
	}
	out := workerStdoutBuffer{limit: limit}
	cmd.Stdout = &out
	cmd.Stderr = nil
	err := cmd.Run()
	if out.overflow {
		return nil, errWorkerStdoutLimit
	}
	return out.buf.Bytes(), err
}
