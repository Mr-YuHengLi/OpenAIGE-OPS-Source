//go:build windows

package state

import "os"

// Windows is for developer-owned test roots only. Server builds target unprivileged Linux.
func private(info os.FileInfo) bool { return info.Mode()&os.ModeSymlink == 0 }
