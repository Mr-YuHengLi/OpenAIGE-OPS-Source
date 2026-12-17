package state

import "golang.org/x/sys/windows"

func (st *Store) free() (int64, error) {
	path, e := windows.UTF16PtrFromString(st.Volume())
	if e != nil {
		return 0, e
	}
	var available uint64
	e = windows.GetDiskFreeSpaceEx(path, &available, nil, nil)
	return int64(available), e
}
