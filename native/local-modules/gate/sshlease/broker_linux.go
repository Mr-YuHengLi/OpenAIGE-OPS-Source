//go:build linux

package sshlease

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// This client never starts a program, accepts a target address, or reads a
// private key. The separate credential-owning service must already be
// provisioned. There is no automatic discovery or reconnect to another boot.
const runtimeRoot = "/run/oa-ssh-lease"
const brokerProtocol = "oa-local-ssh-ipc-v1"
const brokerRecordLimit = 8192
const brokerHeartbeatWindow = 2500 * time.Millisecond

var brokerDown = errors.New("dedicated local SSH supervisor unavailable")

type devicePeer struct {
	uid uint32
	pid int32
}
type brokerFrame struct {
	Version           string
	State             string
	Boot              string
	Ref               string
	Seq               uint64
	Expires           int64
	Certificate       string
	HostFingerprint   string
	TransportClosed   bool
	NoLiveDescendants bool
}
type brokerRequest struct {
	Version      string
	Op           string
	Boot         string
	Ref          string
	Expires      int64
	ClientPublic string
}
type BootBroker struct {
	dir, boot, machine string
	uid                uint32
	owner              devicePeer
	lost               chan struct{}
	invalid            sync.Once
	watcher            net.Conn
}
type fixedUnixRealm struct {
	broker                    *BootBroker
	ref                       string
	deadline                  time.Time
	control                   net.Conn
	queue                     chan string
	closed, failed, dataReady chan struct{}
	claimed                   atomic.Bool
	stopped                   atomic.Bool
	dataTaken                 atomic.Bool
	dataLock                  sync.Mutex
	data                      net.Conn
}

func (p *BootBroker) Lost() <-chan struct{} { return p.lost }
func (p *BootBroker) Close()                { p.invalidate() }
func (p *BootBroker) invalidate() {
	p.invalid.Do(func() { close(p.lost); p.watcher.Close() })
}
func (p *BootBroker) live() bool {
	select {
	case <-p.lost:
		return false
	default:
		return true
	}
}

// OpenBootBroker accepts only the fixed runtime path and a configured
// dedicated *non-root* Unix user distinct from the panel itself. The caller
// must read the UID and machine scope from trusted root-owned setup, never
// from an incoming HTTP/agent request.
func OpenBootBroker(ctx context.Context, uid uint32, machine string) (*BootBroker, error) {
	return openBroker(ctx, runtimeRoot, uid, machine)
}
func openBroker(ctx context.Context, dir string, uid uint32, machine string) (*BootBroker, error) {
	if !filepath.IsAbs(dir) || uid == 0 || uid == uint32(os.Geteuid()) || !hex32.MatchString(machine) {
		return nil, brokerDown
	}
	// The test-only constructor path must not weaken runtimeRoot restrictions.
	if at, e := filepath.EvalSymlinks(dir); e != nil || at != dir {
		return nil, brokerDown
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 && st.Sys().(*syscall.Stat_t).Uid != uid {
		return nil, brokerDown
	}
	p := &BootBroker{dir: dir, uid: uid, machine: machine, lost: make(chan struct{})}
	conn, identity, e := p.connect(ctx, "control.sock")
	if e != nil {
		return nil, brokerDown
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	p.owner = identity
	p.watcher = conn
	conn.SetDeadline(time.Now().Add(time.Second))
	if sendBroker(conn, brokerRequest{Version: brokerProtocol, Op: "watch"}) != nil {
		return nil, brokerDown
	}
	read := bufio.NewReaderSize(conn, brokerRecordLimit)
	first, e := readBroker(read)
	if e != nil || first.Version != brokerProtocol || first.State != "health" || !hex32.MatchString(first.Boot) || first.Seq == 0 {
		return nil, brokerDown
	}
	p.boot = first.Boot
	ok = true
	go p.watch(read, first.Seq)
	return p, nil
}
func (p *BootBroker) watch(r *bufio.Reader, seq uint64) {
	defer p.invalidate()
	for {
		if p.watcher.SetReadDeadline(time.Now().Add(brokerHeartbeatWindow)) != nil {
			return
		}
		f, e := readBroker(r)
		if e != nil || f.Version != brokerProtocol || f.State != "health" || f.Boot != p.boot || f.Seq <= seq ||
			f.Certificate != "" || f.Ref != "" || f.HostFingerprint != "" || f.Expires != 0 || f.TransportClosed || f.NoLiveDescendants {
			return
		}
		seq = f.Seq
	}
}
func (p *BootBroker) connect(ctx context.Context, name string) (net.Conn, devicePeer, error) {
	fail := devicePeer{}
	if name != "control.sock" && !(strings.HasPrefix(name, "d-") && strings.HasSuffix(name, ".sock") && hex32.MatchString(strings.TrimSuffix(strings.TrimPrefix(name, "d-"), ".sock"))) {
		return nil, fail, brokerDown
	}
	full := filepath.Join(p.dir, name)
	// Pin the actual socket and the peer at connect; never follow links or select
	// a remote address supplied by the client.
	st, e := os.Lstat(full)
	if e != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0660 || st.Sys().(*syscall.Stat_t).Uid != p.uid {
		return nil, fail, brokerDown
	}
	d := net.Dialer{Timeout: time.Second}
	c, e := d.DialContext(ctx, "unix", full)
	if e != nil {
		return nil, fail, brokerDown
	}
	u, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, fail, brokerDown
	}
	q, e := u.SyscallConn()
	var peer *syscall.Ucred
	var fault error
	if e != nil || q.Control(func(fd uintptr) {
		peer, fault = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}) != nil ||
		fault != nil || peer == nil || peer.Uid != p.uid || peer.Pid <= 1 {
		c.Close()
		return nil, fail, brokerDown
	}
	return c, devicePeer{peer.Uid, peer.Pid}, nil
}
func readBroker(in *bufio.Reader) (brokerFrame, error) {
	var out brokerFrame
	b, e := in.ReadSlice('\n')
	if e != nil || len(b) < 2 || len(b) >= brokerRecordLimit {
		return out, brokerDown
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if dec.Decode(&out) != nil || dec.Decode(new(any)) != io.EOF {
		return brokerFrame{}, brokerDown
	}
	return out, nil
}
func sendBroker(out io.Writer, q brokerRequest) error { return json.NewEncoder(out).Encode(q) }
func (p *BootBroker) Prepare(ctx context.Context, ref string, deadline time.Time, key []byte) (Instance, Public, error) {
	zero := Public{}
	now := time.Now()
	if !p.live() || !hex32.MatchString(ref) || !now.Before(deadline) || deadline.After(now.Add(91*time.Second)) ||
		len(key) < 32 || len(key) > 256 || !strings.HasPrefix(string(key), "ssh-ed25519 ") {
		return nil, zero, brokerDown
	}
	c, who, e := p.connect(ctx, "control.sock")
	if e != nil {
		return nil, zero, brokerDown
	}
	win := false
	defer func() {
		if !win {
			c.Close()
		}
	}()
	if who != p.owner || !p.live() {
		return nil, zero, brokerDown
	}
	until := now.Add(3 * time.Second)
	if deadline.Before(until) {
		until = deadline
	}
	c.SetDeadline(until)
	endPrepare := context.AfterFunc(ctx, func() { c.Close() })
	if sendBroker(c, brokerRequest{Version: brokerProtocol, Op: "prepare", Boot: p.boot, Ref: ref, Expires: deadline.Unix(), ClientPublic: string(key)}) != nil {
		endPrepare()
		return nil, zero, brokerDown
	}
	in := bufio.NewReaderSize(c, brokerRecordLimit)
	f, e := readBroker(in)
	if !endPrepare() || e != nil || f.Version != brokerProtocol || f.Boot != p.boot || f.Ref != ref || f.State != "issued" || f.Seq != 0 ||
		f.TransportClosed || f.NoLiveDescendants || !p.live() || f.Expires <= time.Now().Unix() || f.Expires > deadline.Unix() ||
		len(f.Certificate) < 60 || len(f.Certificate) >= 4096 || !hex64.MatchString(f.HostFingerprint) {
		return nil, zero, brokerDown
	}
	c.SetDeadline(time.Time{})
	actual := time.Unix(f.Expires, 0)
	holder := &fixedUnixRealm{broker: p, ref: ref, deadline: actual, control: c, queue: make(chan string, 2),
		closed: make(chan struct{}), failed: make(chan struct{}), dataReady: make(chan struct{})}
	go holder.listen(in)
	go holder.send()
	win = true
	return holder, Public{Ref: ref, Scope: p.machine, Principal: "oa-lease-" + ref, Certificate: []byte(f.Certificate), HostFingerprint: f.HostFingerprint, Deadline: actual}, nil
}
func (h *fixedUnixRealm) listen(r *bufio.Reader) {
	defer close(h.failed)
	defer h.control.Close()
	defer h.closeData()
	ready := false
	for {
		f, e := readBroker(r)
		if e != nil || f.Version != brokerProtocol || f.Boot != h.broker.boot || f.Ref != h.ref ||
			f.Seq != 0 || f.Expires != 0 || f.Certificate != "" || f.HostFingerprint != "" {
			return
		}
		switch f.State {
		case "data_ready":
			if ready || !h.claimed.Load() || f.TransportClosed || f.NoLiveDescendants {
				return
			}
			ready = true
			if !h.stopped.Load() {
				close(h.dataReady)
			}
		case "closed":
			if f.TransportClosed && f.NoLiveDescendants {
				close(h.closed)
			}
			return
		default:
			return
		}
	}
}
func (h *fixedUnixRealm) closeData() {
	h.dataLock.Lock()
	if h.data != nil {
		_ = h.data.Close()
		h.data = nil
	}
	h.dataLock.Unlock()
}
func (h *fixedUnixRealm) send() {
	for {
		select {
		case <-h.failed:
			return
		case <-h.broker.lost:
			// Never acknowledge remote process cleanup on health EOF. The trusted
			// service watchdog and session cgroup remain independently authoritative.
			h.control.Close()
			h.closeData()
			return
		case op := <-h.queue:
			if h.control.SetWriteDeadline(time.Now().Add(time.Second)) != nil ||
				sendBroker(h.control, brokerRequest{Version: brokerProtocol, Op: op, Boot: h.broker.boot, Ref: h.ref}) != nil {
				h.control.Close()
				return
			}
		}
	}
}
func (h *fixedUnixRealm) Claim() error {
	if !h.broker.live() || h.stopped.Load() || !time.Now().Before(h.deadline) || !h.claimed.CompareAndSwap(false, true) {
		return brokerDown
	}
	select {
	case <-h.failed:
		return brokerDown
	case h.queue <- "claim":
		return nil
	default:
		return brokerDown
	}
}
func (h *fixedUnixRealm) Stop() (<-chan struct{}, error) {
	if h.stopped.CompareAndSwap(false, true) {
		select {
		case h.queue <- "stop":
		default:
			h.control.Close()
		}
	}
	return h.closed, nil
}
func (h *fixedUnixRealm) ConnectFixed(ctx context.Context) (net.Conn, error) {
	if !h.claimed.Load() || h.stopped.Load() || !h.broker.live() || !time.Now().Before(h.deadline) || !h.dataTaken.CompareAndSwap(false, true) {
		return nil, brokerDown
	}
	select {
	case <-h.dataReady:
	case <-h.broker.lost:
		return nil, brokerDown
	case <-h.failed:
		return nil, brokerDown
	case <-ctx.Done():
		return nil, brokerDown
	}
	c, peer, e := h.broker.connect(ctx, "d-"+h.ref+".sock")
	if e != nil {
		return nil, brokerDown
	}
	h.dataLock.Lock()
	defer h.dataLock.Unlock()
	if peer != h.broker.owner || h.stopped.Load() || !h.broker.live() || !time.Now().Before(h.deadline) {
		c.Close()
		return nil, brokerDown
	}
	select {
	case <-h.failed:
		c.Close()
		return nil, brokerDown
	default:
	}
	h.data = c
	return c, nil
}
