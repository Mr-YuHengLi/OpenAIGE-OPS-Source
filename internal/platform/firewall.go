package platform

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

// LocalPeer only talks to one pre-authorized local process. It cannot start a daemon.
type LocalPeer struct {
	Path     string
	UID, PID int
}

func (p LocalPeer) Check() error {
	if p.UID < 0 || p.PID < 1 || !filepath.IsAbs(p.Path) || filepath.Clean(p.Path) != p.Path {
		return fmt.Errorf("an absolute socket path and pinned broker UID/PID are required")
	}
	actual, e := filepath.EvalSymlinks(p.Path)
	if e != nil || actual != p.Path {
		return fmt.Errorf("untrusted socket path")
	}
	dir, e := os.Lstat(filepath.Dir(p.Path))
	if e != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("insecure socket directory")
	}
	s, e := os.Lstat(p.Path)
	if e != nil || s.Mode()&os.ModeSocket == 0 || s.Mode().Perm()&0007 != 0 {
		return fmt.Errorf("untrusted socket")
	}
	return nil
}

// MatchesProcess applies SO_PEERCRED to the accepted end of an authenticated local channel.
func (p LocalPeer) MatchesProcess(c net.Conn) bool { return p.UID > 0 && p.PID > 1 && p.verify(c) }
func (p LocalPeer) Connect(ctx context.Context) (net.Conn, error) {
	if err := p.Check(); err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: time.Second}
	c, e := d.DialContext(ctx, "unix", p.Path)
	if e != nil {
		return nil, e
	}
	if !p.verify(c) || c.SetDeadline(time.Now().Add(12*time.Second)) != nil {
		c.Close()
		return nil, fmt.Errorf("local identity verification failed")
	}
	return c, nil
}
