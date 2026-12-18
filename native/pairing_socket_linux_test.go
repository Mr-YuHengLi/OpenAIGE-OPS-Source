package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPairingSocketPrivateDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pair.sock")
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if errors.Is(err, syscall.EPERM) {
		t.Skip("AF_UNIX is unavailable in this execution sandbox")
	}
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := listenPairingSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	entry, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Mode()&os.ModeSocket == 0 || entry.Mode().Perm() != 0600 {
		t.Fatalf("unexpected pairing socket mode: %s", entry.Mode())
	}
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
}

func TestPairingSocketPreservesUnexpectedFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pair.sock")
	if err := os.WriteFile(path, []byte("placeholder"), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := listenPairingSocket(path)
	if err == nil {
		listener.Close()
		t.Fatal("must not replace the existing file")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "placeholder" {
		t.Fatal("existing file was not preserved")
	}
}
