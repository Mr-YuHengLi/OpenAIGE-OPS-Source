package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestVerifyPanelEd25519Contract(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("ordinary panel receipt")
	sig := ed25519.Sign(key, data)
	if !verifyPanelEd25519(pub, data, sig) {
		t.Fatal("rejected a valid receipt")
	}
	if verifyPanelEd25519(nil, data, sig) || verifyPanelEd25519(pub, data, nil) {
		t.Fatal("accepted missing verifier input")
	}
}

func TestWorkerCaptureChild(t *testing.T) {
	switch os.Getenv("PANEL_TEST_WORKER_IO_MODE") {
	case "normal":
		fmt.Fprint(os.Stdout, "ordinary stdout")
		fmt.Fprint(os.Stderr, "diagnostic stream")
		os.Exit(0)
	case "long":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "exit":
		fmt.Fprint(os.Stderr, "diagnostic stream")
		os.Exit(4)
	}
}

func TestRunWorkerStdoutContract(t *testing.T) {
	command := func(mode string) *exec.Cmd {
		cmd := exec.Command(os.Args[0], "-test.run=^TestWorkerCaptureChild$")
		cmd.Env = append(os.Environ(), "PANEL_TEST_WORKER_IO_MODE="+mode)
		return cmd
	}
	for _, limit := range []int{32, len("ordinary stdout")} {
		out, err := runWorkerStdout(command("normal"), limit)
		if err != nil || string(out) != "ordinary stdout" {
			t.Fatalf("unexpected worker stdout: %q / %v", out, err)
		}
	}
	out, err := runWorkerStdout(command("normal"), 3)
	if out != nil || !errors.Is(err, errWorkerStdoutLimit) {
		t.Fatal("worker protocol over limit was accepted")
	}
	out, err = runWorkerStdout(command("exit"), 32)
	var exit *exec.ExitError
	if len(out) != 0 || !errors.As(err, &exit) || exit.ExitCode() != 4 || len(exit.Stderr) != 0 {
		t.Fatal("failed worker did not preserve exit code without diagnostics")
	}
}

func TestRunWorkerStdoutKeepsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWorkerCaptureChild$")
	cmd.Env = append(os.Environ(), "PANEL_TEST_WORKER_IO_MODE=long")
	if _, err := runWorkerStdout(cmd, 32); err == nil || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("worker ignored its caller's context deadline")
	}
}
