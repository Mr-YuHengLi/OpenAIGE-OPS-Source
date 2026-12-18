package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

func listenPairingSocket(socketPath string) (*net.UnixListener, error) {
	// Verify the installer-provisioned directory before binding: a socket
	// inherits the process umask and chmod can only tighten it after bind.
	dir, err := os.Lstat(filepath.Dir(socketPath))
	if err != nil {
		return nil, fmt.Errorf("pairing socket directory: %w", err)
	}
	stat, ok := dir.Sys().(*syscall.Stat_t)
	if !dir.IsDir() || dir.Mode().Perm() != 0700 || !ok || stat.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("pairing socket directory must be private and owned by the panel")
	}

	entry, err := os.Lstat(socketPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("inspect pairing socket: %w", err)
	case entry.Mode()&os.ModeSocket == 0:
		return nil, errors.New("pairing socket path is not a socket")
	default:
		if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("remove stale pairing socket: %w", err)
		}
	}

	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen on pairing socket: %w", err)
	}
	if err := os.Chmod(socketPath, 0600); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("set pairing socket permissions: %w", err)
	}
	return listener, nil
}
