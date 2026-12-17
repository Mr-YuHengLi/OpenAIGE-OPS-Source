//go:build linux || darwin

package state

import (
	"os"
	"syscall"
)

func private(info os.FileInfo) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && s.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0077 == 0 && (info.IsDir() || s.Nlink == 1)
}
