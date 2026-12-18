//go:build linux

package sshlease

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// The engine implements a fixed root-owned systemd OpenSSH realm only.
// Nothing here dispatches arbitrary commands, listens on a network socket, or
// supplies target hosts, user accounts, file paths or systemd properties.
const engineSocket = "/run/oa-ssh-engine/engine.sock"

var engineDown = errors.New("restricted local SSH engine unavailable")

type engineQuery struct {
	Version int    "json:\"version\""
	Op      string "json:\"op\""
	Ref     string "json:\"ref\""
	Expires int64  "json:\"expires\""
}
type engineAck struct {
	Version int    "json:\"version\""
	Ref     string "json:\"ref\""
	Status  string "json:\"status\""
}
type SystemdEngine struct{ socket string }
type systemdRealm struct {
	engine          *SystemdEngine
	intent          ActorIntent
	owner           devicePeer
	mu              sync.Mutex
	started, closed bool
	ctl             *net.UnixConn
	data            net.Conn
}

func NewSystemdEngine() *SystemdEngine { return &SystemdEngine{socket: engineSocket} }
func (e *SystemdEngine) connect(ctx context.Context) (*net.UnixConn, devicePeer, error) {
	bad := devicePeer{}
	dir := filepath.Dir(e.socket)
	real, x := filepath.EvalSymlinks(dir)
	st, y := os.Lstat(dir)
	if x != nil || y != nil || real != dir || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, bad, engineDown
	}
	st, x = os.Lstat(e.socket)
	if x != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0660 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, bad, engineDown
	}
	d := net.Dialer{Timeout: time.Second}
	f, x := d.DialContext(ctx, "unix", e.socket)
	if x != nil {
		return nil, bad, engineDown
	}
	c, ok := f.(*net.UnixConn)
	if !ok {
		f.Close()
		return nil, bad, engineDown
	}
	peer, x := readUnixPeer(c)
	if x != nil || peer.uid != 0 || peer.pid <= 1 {
		c.Close()
		return nil, bad, engineDown
	}
	return c, peer, nil
}
func engineReply(ctx context.Context, c *net.UnixConn, query engineQuery, want string) (net.Conn, error) {
	seconds := 2
	if query.Op == "open" {
		seconds = 6
	}
	cutoff := time.Now().Add(time.Duration(seconds) * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(cutoff) {
		cutoff = end
	}
	if ctx.Err() != nil || c.SetDeadline(cutoff) != nil {
		return nil, engineDown
	}
	wake := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer wake()
	if json.NewEncoder(c).Encode(query) != nil {
		return nil, engineDown
	}
	raw := make([]byte, 513)
	ancillary := make([]byte, syscall.CmsgSpace(16))
	var offsets int
	var descriptors []int
	defer func() {
		for _, fd := range descriptors {
			if fd >= 0 {
				_ = syscall.Close(fd)
			}
		}
	}()
	for {
		n, o, flags, _, e := c.ReadMsgUnix(raw[offsets:], ancillary)
		if o > 0 {
			msgs, err := syscall.ParseSocketControlMessage(ancillary[:o])
			if err != nil {
				return nil, engineDown
			}
			for _, m := range msgs {
				fds, err := syscall.ParseUnixRights(&m)
				if err != nil {
					return nil, engineDown
				}
				for _, fd := range fds {
					syscall.CloseOnExec(fd)
					descriptors = append(descriptors, fd)
				}
			}
		}
		if e != nil || n == 0 || flags&(syscall.MSG_CTRUNC|syscall.MSG_TRUNC) != 0 {
			return nil, engineDown
		}
		offsets += n
		if offsets >= len(raw) || len(descriptors) > 1 {
			return nil, engineDown
		}
		if at := bytes.IndexByte(raw[:offsets], '\n'); at >= 0 {
			if at != offsets-1 {
				return nil, engineDown
			}
			break
		}
	}
	var packet engineAck
	dec := json.NewDecoder(bytes.NewReader(raw[:offsets]))
	dec.DisallowUnknownFields()
	if dec.Decode(&packet) != nil || dec.Decode(new(any)) != io.EOF || packet.Version != 1 || packet.Ref != query.Ref || packet.Status != want || ctx.Err() != nil {
		return nil, engineDown
	}
	if want != "opened" {
		if len(descriptors) != 0 {
			return nil, engineDown
		}
		return nil, nil
	}
	if len(descriptors) != 1 {
		return nil, engineDown
	}
	fd := descriptors[0]
	pass, e := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if e != nil || pass != syscall.SOCK_STREAM {
		return nil, engineDown
	}
	addr, e := syscall.Getpeername(fd)
	if e != nil {
		return nil, engineDown
	}
	if _, ok := addr.(*syscall.SockaddrUnix); !ok {
		return nil, engineDown
	}
	rawPeer, e := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	controlPeer, e2 := readUnixPeer(c)
	if e != nil || e2 != nil || rawPeer == nil || rawPeer.Uid != 0 || rawPeer.Pid != controlPeer.pid {
		return nil, engineDown
	}
	of := os.NewFile(uintptr(fd), "isolated-ssh-realm-fd")
	descriptors[0] = -1
	stream, e := net.FileConn(of)
	of.Close()
	if e != nil {
		return nil, engineDown
	}
	return stream, nil
}
func (e *SystemdEngine) health(ctx context.Context) (devicePeer, error) {
	c, p, x := e.connect(ctx)
	if x != nil {
		return devicePeer{}, engineDown
	}
	defer c.Close()
	_, x = engineReply(ctx, c, engineQuery{Version: 1, Op: "health"}, "ready")
	return p, x
}
func (e *SystemdEngine) Healthy(ctx context.Context) bool {
	_, x := e.health(ctx)
	return x == nil
}
func (e *SystemdEngine) Prepare(ctx context.Context, intent ActorIntent) (ResidentRealm, error) {
	now := time.Now()
	if !hex32.MatchString(intent.Ref) || intent.Principal != "oa-lease-"+intent.Ref || !now.Before(intent.Expires) ||
		intent.Expires.After(now.Add(90*time.Second)) {
		return nil, engineDown
	}
	owner, x := e.health(ctx)
	if x != nil {
		return nil, engineDown
	}
	return &systemdRealm{engine: e, owner: owner, intent: intent}, nil
}
func (r *systemdRealm) Start(ctx context.Context) (net.Conn, error) {
	r.mu.Lock()
	if r.started || r.closed {
		r.mu.Unlock()
		return nil, engineDown
	}
	r.started = true
	r.mu.Unlock()
	c, p, e := r.engine.connect(ctx)
	if e != nil {
		return nil, engineDown
	}
	r.mu.Lock()
	if r.closed || p != r.owner {
		r.mu.Unlock()
		c.Close()
		return nil, engineDown
	}
	r.ctl = c
	r.mu.Unlock()
	f, e := engineReply(ctx, c, engineQuery{Version: 1, Op: "open", Ref: r.intent.Ref, Expires: r.intent.Expires.Unix()}, "opened")
	if e != nil {
		c.Close()
		return nil, engineDown
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || ctx.Err() != nil {
		f.Close()
		c.Close()
		return nil, engineDown
	}
	_ = c.SetDeadline(time.Time{})
	r.data = f
	return f, nil
}
func (r *systemdRealm) Close(ctx context.Context) (bool, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return false, engineDown
	}
	r.closed = true
	wasStart := r.started
	control, stream := r.ctl, r.data
	r.mu.Unlock()
	if stream != nil {
		stream.Close()
	}
	if control != nil {
		defer control.Close()
	}
	if !wasStart {
		return true, nil
	}
	c, p, e := r.engine.connect(ctx)
	if e != nil {
		return false, engineDown
	}
	defer c.Close()
	if p != r.owner {
		return false, engineDown
	}
	if _, e = engineReply(ctx, c, engineQuery{Version: 1, Op: "close", Ref: r.intent.Ref, Expires: r.intent.Expires.Unix()}, "verified"); e != nil {
		return false, engineDown
	}
	return true, nil
}
