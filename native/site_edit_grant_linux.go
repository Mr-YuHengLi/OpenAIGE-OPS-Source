//go:build linux

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Stable inode shared with the isolated Python writer. Hold only for the
// state-file switch; never run a worker while holding this lock.
func fileWriteGrantLock(path string) (func(), error) {
	fd, err := unix.Open(path+".file-lease", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	var info unix.Stat_t
	if err = unix.Fstat(fd, &info); err != nil || info.Uid != uint32(os.Geteuid()) || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Mode&0077 != 0 || info.Nlink != 1 {
		unix.Close(fd)
		return nil, errors.New("unsafe file write grant lock")
	}
	if err = unix.Flock(fd, unix.LOCK_EX); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return func() { unix.Close(fd) }, nil
}
