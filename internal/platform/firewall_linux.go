package platform

import (
	"golang.org/x/sys/unix"
	"net"
)

func (p LocalPeer) verify(c net.Conn) bool {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, e := u.SyscallConn()
	if e != nil {
		return false
	}
	good := false
	e = raw.Control(func(fd uintptr) {
		peer, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		good = err == nil && peer != nil && int(peer.Uid) == p.UID && int(peer.Pid) == p.PID
	})
	return e == nil && good
}
