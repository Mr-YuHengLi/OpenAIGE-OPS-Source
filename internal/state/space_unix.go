//go:build linux || darwin

package state

import "golang.org/x/sys/unix"

func (st *Store) free() (int64, error) {
	var f unix.Statfs_t
	if err := unix.Statfs(st.Volume(), &f); err != nil {
		return 0, err
	}
	return int64(f.Bsize) * int64(f.Bavail), nil
}
