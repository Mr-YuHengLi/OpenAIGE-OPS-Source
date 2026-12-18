//go:build linux

package sshlease

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// ActorFactory belongs to independent system-controlled OpenSSH, never a
// shell invoker in the broker. It accepts no target, account, path, command
// line, agent key or signer credential. Prepare must not expose a data
// endpoint; Start may return only its captured local SSH connection.
type ActorFactory interface {
	Healthy(context.Context) bool
	Prepare(context.Context, ActorIntent) (ResidentRealm, error)
}
type ActorIntent struct {
	Ref, Principal string
	Expires        time.Time
}
type ResidentRealm interface {
	Start(context.Context) (net.Conn, error)
	Close(context.Context) (observedNoLiveDescendants bool, err error)
}

type BrokerService struct {
	uid            uint32
	dir, boot, pin string
	issuer         ssh.Signer
	factory        ActorFactory
	lane           chan struct{}
	active         map[string]struct{}
	used           map[string]time.Time
	mu             sync.Mutex
}

// NewBrokerService permits only a dedicated non-root signer/broker process
// in the trusted fixed runtime directory. The SSH engine and shell identity
// must be established by separate supported OS configuration; none of their
// private configuration or permanent permissions come from a request.
func NewBrokerService(panelUID uint32, hostPublic []byte, signer ssh.Signer, factory ActorFactory) (*BrokerService, error) {
	return newBrokerService(runtimeRoot, panelUID, hostPublic, signer, factory)
}
func newBrokerService(dir string, panelUID uint32, hostPublic []byte, signer ssh.Signer, factory ActorFactory) (*BrokerService, error) {
	hk, e := parseOne(hostPublic, ssh.KeyAlgoED25519)
	if e != nil || signer == nil || signer.PublicKey().Type() != ssh.KeyAlgoED25519 || samePublic(hk, signer.PublicKey()) ||
		factory == nil || os.Geteuid() == 0 || uint32(os.Geteuid()) == panelUID || panelUID == 0 {
		return nil, brokerDown
	}
	normal, e := filepath.EvalSymlinks(dir)
	st, f := os.Lstat(dir)
	if e != nil || f != nil || !filepath.IsAbs(dir) || normal != dir || !st.IsDir() || st.Mode().Perm()&0022 != 0 ||
		st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, brokerDown
	}
	var b [16]byte
	if _, e = rand.Read(b[:]); e != nil {
		return nil, brokerDown
	}
	return &BrokerService{uid: panelUID, dir: dir, boot: hex.EncodeToString(b[:]), pin: keyDigest(hk), issuer: signer,
		factory: factory, lane: make(chan struct{}, 16), active: make(map[string]struct{}), used: make(map[string]time.Time)}, nil
}
func samePublic(a, b ssh.PublicKey) bool { return a != nil && b != nil && keyDigest(a) == keyDigest(b) }
func (b *BrokerService) healthy(ctx context.Context) bool {
	c, cancel := context.WithTimeout(ctx, 180*time.Millisecond)
	defer cancel()
	return c.Err() == nil && b.factory.Healthy(c) && c.Err() == nil
}

// Serve uses a listener inherited or bound in a root-prepared runtime dir and
// isolates outer connection limits. It does not bind a public network port.
func (b *BrokerService) Serve(ctx context.Context,listener *net.UnixListener)error{
 return b.ServeReady(ctx,listener,nil)
}
// Reads ready only after all socket and engine checks, with an already
// listening inherited Unix socket. An HTTP layer cannot call this callback.
func (b *BrokerService) ServeReady(ctx context.Context, listener *net.UnixListener,onReady func()error) (final error) {
	if listener == nil || listener.Addr().String() != filepath.Join(b.dir, "control.sock") || !b.healthy(ctx) {
		return brokerDown
	}
	if b.validateOwnSocket(listener.Addr().String()) != nil || ctx.Err()!=nil {
		return brokerDown
	}
    if onReady!=nil&&onReady()!=nil{return brokerDown}
	control, end := context.WithCancel(ctx)
	var workers sync.WaitGroup
	go func() { <-control.Done(); listener.Close() }()
	defer func() {
		end()
		_ = listener.Close()
		drained := make(chan struct{})
		go func() { workers.Wait(); close(drained) }()
		select {
		case <-drained:
		case <-time.After(4 * time.Second):
			// The engine's independent held-control-fd lifetime and cgroup watchdog
			// remain the last line of defense. Do not report a clean shutdown.
			final = brokerDown
		}
	}()
	for {
		c, e := listener.AcceptUnix()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return brokerDown
		}
		peer, e := readUnixPeer(c)
		if e != nil || peer.uid != b.uid || peer.pid <= 1 {
			c.Close()
			continue
		}
		select {
		case b.lane <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-b.lane }()
				b.handle(control, c, peer)
			}()
		default:
			c.Close()
		}
	}
}
func readUnixPeer(c *net.UnixConn) (devicePeer, error) {
	var u *syscall.Ucred
	var fault error
	f, e := c.SyscallConn()
	if e != nil || f.Control(func(fd uintptr) { u, fault = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) }) != nil ||
		fault != nil || u == nil {
		return devicePeer{}, brokerDown
	}
	return devicePeer{u.Uid, u.Pid}, nil
}
func (b *BrokerService) validateOwnSocket(f string) error {
	st, e := os.Lstat(f)
	if e != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0660 ||
		st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return brokerDown
	}
	return nil
}
func readRequest(r *bufio.Reader) (brokerRequest, error) {
	var q brokerRequest
	line, e := r.ReadSlice('\n')
	if e != nil || len(line) >= brokerRecordLimit {
		return q, brokerDown
	}
	j := json.NewDecoder(strings.NewReader(string(line)))
	j.DisallowUnknownFields()
	if j.Decode(&q) != nil || j.Decode(new(any)) != io.EOF || q.Version != brokerProtocol {
		return brokerRequest{}, brokerDown
	}
	return q, nil
}
func (b *BrokerService) frame(c *net.UnixConn, f brokerFrame) error {
	f.Version, f.Boot = brokerProtocol, b.boot
	if c.SetWriteDeadline(time.Now().Add(time.Second)) != nil {
		return brokerDown
	}
	return json.NewEncoder(c).Encode(f)
}
func (b *BrokerService) claim(ref string, deadline time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	for used, end := range b.used {
		if !now.Before(end) {
			delete(b.used, used)
		}
	}
	if !now.Before(deadline) || len(b.active) >= 8 || len(b.used) >= 256 {
		return false
	}
	if _, dup := b.active[ref]; dup {
		return false
	}
	if _, dup := b.used[ref]; dup {
		return false
	}
	b.active[ref] = struct{}{}
	// Keep each consumed reference until its signed certificate cannot be
	// valid; process restart also changes the authenticated boot generation.
	b.used[ref] = deadline
	return true
}
func (b *BrokerService) clear(ref string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.active, ref)
}
func (b *BrokerService) handle(ctx context.Context, c *net.UnixConn, p devicePeer) {
	defer c.Close()
	if c.SetReadDeadline(time.Now().Add(1500*time.Millisecond)) != nil {
		return
	}
	r := bufio.NewReaderSize(c, brokerRecordLimit)
	q, e := readRequest(r)
	if e != nil {
		return
	}
	if q.Op == "watch" && q.Boot == "" && q.Ref == "" && q.ClientPublic == "" && q.Expires == 0 {
		tick := time.NewTicker(400 * time.Millisecond)
		defer tick.Stop()
		var lastGood time.Time
		var seq uint64
		for {
			if b.healthy(ctx) {
				lastGood = time.Now()
				seq++
				if b.frame(c, brokerFrame{State: "health", Seq: seq}) != nil {
					return
				}
			} else if lastGood.IsZero() || time.Since(lastGood) > 1600*time.Millisecond {
				return
			}
			// A single slow probe sends no success frame, but shouldn't retire
			// other already-authenticated local sessions. Independent 30-90s
			// lease deadlines, explicit Stop and held FDs are unchanged.
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}
	clock := time.Now()
	if q.Op != "prepare" || q.Boot != b.boot || !hex32.MatchString(q.Ref) ||
		q.Expires <= clock.Unix()+2 || q.Expires > clock.Unix()+90 || len(q.ClientPublic) > 256 || !b.healthy(ctx) {
		return
	}
	client, e := parseOne([]byte(q.ClientPublic), ssh.KeyAlgoED25519)
	if e != nil || samePublic(client, b.issuer.PublicKey()) || keyDigest(client) == b.pin || !b.claim(q.Ref, time.Unix(q.Expires, 0)) {
		return
	}
	lease := ActorIntent{Ref: q.Ref, Principal: "oa-lease-" + q.Ref, Expires: time.Unix(q.Expires, 0)}
	life, cancel := context.WithDeadline(ctx, lease.Expires)
	defer cancel()
	var actor ResidentRealm
	var local, realm net.Conn
	var listener *net.UnixListener
	defer func() {
		cancel()
		if listener != nil {
			listener.Close()
		}
		if local != nil {
			local.Close()
		}
		if realm != nil {
			realm.Close()
		}
		if actor == nil {
			b.clear(q.Ref)
			return
		}
		finish, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		if ok, e := actor.Close(finish); e == nil && ok {
			b.clear(q.Ref)
			_ = b.frame(c, brokerFrame{State: "closed", Ref: q.Ref, TransportClosed: true, NoLiveDescendants: true})
		}
		// Keep the reference blocked on unverified teardown. The effective
		// process boundary is the supervised actor; only an audited restart after
		// independent process cleanup may purge this in-memory tombstone.
	}()
	prep, done := context.WithTimeout(life, 2*time.Second)
	actor, e = b.factory.Prepare(prep, lease)
	done()
	if e != nil || actor == nil || life.Err() != nil {
		return
	}
	certificate := ssh.Certificate{
		Key: client, Serial: uint64(clock.UnixNano()), CertType: ssh.UserCert, KeyId: lease.Principal,
		ValidPrincipals: []string{lease.Principal}, ValidAfter: uint64(time.Now().Unix() - 1), ValidBefore: uint64(q.Expires),
		Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": "127.0.0.1"}, Extensions: map[string]string{"permit-pty": ""}},
	}
	if e = certificate.SignCert(rand.Reader, b.issuer); e != nil || life.Err() != nil {
		return
	}
	if b.frame(c, brokerFrame{State: "issued", Ref: q.Ref, Expires: q.Expires, HostFingerprint: b.pin, Certificate: string(ssh.MarshalAuthorizedKey(&certificate))}) != nil {
		return
	}
	c.SetReadDeadline(lease.Expires)
	events := make(chan string, 3)
	go func() {
		defer close(events)
		for {
			x, e := readRequest(r)
			if e != nil || x.Ref != q.Ref || x.Boot != b.boot || x.ClientPublic != "" || x.Expires != 0 || (x.Op != "claim" && x.Op != "stop") {
				return
			}
			select {
			case events <- x.Op:
			case <-life.Done():
				return
			}
		}
	}()
	select {
	case action := <-events:
		if action != "claim" {
			return
		}
	case <-life.Done():
		return
	}
	// Only this already-verified panel process may reach the exact data
	// endpoint, which didn't exist before the one permitted claim.
	if !b.healthy(life) {
		return
	}
	path := filepath.Join(b.dir, "d-"+q.Ref+".sock")
	if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		return
	}
	listener, e = net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return
	}
	if os.Chmod(path, 0660) != nil || b.validateOwnSocket(path) != nil {
		return
	}
	listener.SetDeadline(lease.Expires)
	if b.frame(c, brokerFrame{State: "data_ready", Ref: q.Ref}) != nil {
		return
	}
	arrivals := make(chan *net.UnixConn)
	go func() {
		first, e := listener.AcceptUnix()
		if e != nil {
			close(arrivals)
			return
		}
		select {
		case arrivals <- first:
		case <-life.Done():
			first.Close()
		}
	}()
	select {
	case incoming := <-arrivals:
		if incoming == nil {
			return
		}
		local = incoming
		same, e := readUnixPeer(incoming)
		if e != nil || p != same {
			return
		}
	case <-events:
		return
	case <-life.Done():
		return
	}
	listener.Close()
	take := make(chan net.Conn)
	go func() {
		stream, e := actor.Start(life)
		if e != nil || stream == nil {
			close(take)
			return
		}
		select {
		case take <- stream:
		case <-life.Done():
			stream.Close()
		}
	}()
	select {
	case realm = <-take:
		if realm == nil {
			return
		}
	case <-events:
		return
	case <-life.Done():
		return
	}
	eof := make(chan struct{}, 2)
	bridge := func(to, from net.Conn) {
		buffer := make([]byte, 16*1024)
		_, _ = io.CopyBuffer(to, from, buffer)
		eof <- struct{}{}
	}
	go bridge(local, realm)
	go bridge(realm, local)
	select {
	case <-eof:
	case <-events:
	case <-life.Done():
	}
}
