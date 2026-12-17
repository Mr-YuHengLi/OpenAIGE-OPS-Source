package panel

// Separate, non-HTTP, process-specific operator socket. No control request
// is accepted on the normal workspace connection, even from an owner.
import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func (s *Handler) EnableTour(ctx context.Context, carrier string) error {
	return s.tourServer(ctx, carrier, 0)
}
func (s *Handler) tourServer(ctx context.Context, carrier string, operator uint32) error {
	bad := errors.New("visit control requires a private workspace path")
	base := filepath.Dir(carrier)
	if s.trial != nil || os.Geteuid() < 1 || !filepath.IsAbs(carrier) || filepath.Base(carrier) != "workspace.sock" ||
		filepath.Clean(carrier) != carrier || s.firewall != nil || s.issuer != nil {
		return bad
	}
	real, e := filepath.EvalSymlinks(base)
	if e != nil || real != base {
		return bad
	}
	var d, ws unix.Stat_t
	if unix.Lstat(base, &d) != nil || d.Mode&unix.S_IFMT != unix.S_IFDIR || d.Mode&0027 != 0 || int(d.Uid) != os.Geteuid() ||
		unix.Lstat(carrier, &ws) != nil || ws.Mode&unix.S_IFMT != unix.S_IFSOCK || ws.Mode&0777 != 0660 ||
		ws.Nlink != 1 || int(ws.Uid) != os.Geteuid() {
		return bad
	}
	path := filepath.Join(base, fmt.Sprintf("visit-%d.sock", os.Getpid()))
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return e
	}
	if os.Chmod(path, 0600) != nil {
		ln.Close()
		return bad
	}
	a := &shortAccess{now: time.Now}
	s.trial = a
	context.AfterFunc(ctx, func() { ln.Close() })
	go func() {
		defer ln.Close()
		defer a.operator("revoke")
		for {
			c, e := ln.AcceptUnix()
			if e != nil {
				return
			}
			func() {
				defer c.Close()
				if c.SetDeadline(time.Now().Add(time.Second)) != nil {
					return
				}
				raw, err := c.SyscallConn()
				if err != nil {
					return
				}
				approved := false
				err = raw.Control(func(fd uintptr) {
					peer, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
					approved = e == nil && peer != nil && peer.Uid == operator && peer.Pid > 1
				})
				if err != nil || !approved {
					return
				}
				msg, e := io.ReadAll(io.LimitReader(c, 12))
				if e != nil || ctx.Err() != nil {
					return
				}
				cmd := string(msg)
				if cmd != "status" && cmd != "arm" && cmd != "revoke" {
					return
				}
				io.WriteString(c, a.operator(cmd)+"\n")
			}()
		}
	}()
	return nil
}
