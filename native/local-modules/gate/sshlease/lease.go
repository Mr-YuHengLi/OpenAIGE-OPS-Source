// Package sshlease coordinates one bounded, asynchronously prepared local SSH
// transport. It neither runs a shell nor dials any address. The production
// process must use an exact canonical agent link and approved supervisor.
package sshlease

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"regexp"
	"sync"
	"time"
)

var (
	bad         = errors.New("lease boundary rejected")
	pending     = errors.New("lease close not verified")
	unavailable = errors.New("local SSH supervisor unavailable")
	hex16       = regexp.MustCompile("^[a-f0-9]{16}$")
	hex32       = regexp.MustCompile("^[a-f0-9]{32}$")
	hex64       = regexp.MustCompile("^[a-f0-9]{64}$")
)

type Subject struct {
	Slot, ID, Fingerprint string
	PairKey               [32]byte
}
type Grant struct {
	Bound    Subject
	Scope    string
	Epoch    string
	Deadline time.Time
}
type Request struct {
	Bound     Subject
	Scope     string
	Epoch     string
	RequestID string
	Key       []byte
}
type View struct {
	Epoch            string
	Deadline         time.Time
	Closed           bool
	State            string
	Reason           string
	AdmissionClaimed bool
}
type closedEvidence struct {
	epoch     string
	doneAt    time.Time
	admission bool
	reason    string
}

type Public struct {
	Ref             string
	Scope           string
	Principal       string
	Certificate     []byte
	HostFingerprint string
	Deadline        time.Time
}
type Instance interface {
	// Stop must never target a process or address supplied by the requester.
	// Implementations use an already-owned dedicated process handle/cgroup.
	// Stop must be idempotent, quick to initiate and return a channel that
	// closes only after descendants and the transport are verifiably gone.
	Stop() (<-chan struct{}, error)
	// Claim grants the independently owned one-shot data transport. It must
	// be local and nonblocking because it runs inside the canonical lock.
	Claim() error
}

// FixedStream is the already-owned local SSH stream for this instance.
// ConnectFixed may wait, but it cannot accept a target, path or user argument.
type FixedStream interface {
	Instance
	ConnectFixed(context.Context) (net.Conn, error)
}
type Claim struct {
	Target   FixedStream
	Deadline time.Time
}
type Supervisor interface {
	Prepare(ctx context.Context, id string, deadline time.Time, opensshPub []byte) (Instance, Public, error)
}

// Within must use the unique a.slots[subject.Slot] pointer and hold its mutex
// until fn finishes. Paired-ID/public-key/generation and revocation are checked
// without retaining a stale snapshot or acquiring a second machineLink lock.
type Stamp interface {
	Within(subject Subject, fn func() error) error
}
type bookEntry struct {
	grant    Grant
	current  *entry
	spent    bool
	revoked  bool
	terminal *closedEvidence
}
type entry struct {
	ref      string
	deadline time.Time
	ctx      context.Context
	stop     context.CancelFunc
	instance Instance
	claimed  bool
	closing  bool
	reason   string
}
type Gate struct {
	mu             sync.Mutex
	slots          map[string]*bookEntry
	recent         map[Subject]closedEvidence
	machine        string
	pin            string
	hostKey, caKey string // canonical public records only, fixed at trusted initialization
	sup            Supervisor
	clock          func() time.Time
	newRef         func() string
	verify         func(subject Subject, pub []byte, r Public) bool
	nowStamp       Stamp
}

func newGate(machine, hostPin string, s Supervisor, c Stamp, clock func() time.Time, nonce func() string, verify func(Subject, []byte, Public) bool) (*Gate, error) {
	if !hex32.MatchString(machine) || !hex64.MatchString(hostPin) || s == nil || c == nil || clock == nil || nonce == nil || verify == nil {
		return nil, bad
	}
	return &Gate{slots: make(map[string]*bookEntry), recent: make(map[Subject]closedEvidence), machine: machine, pin: hostPin, sup: s, nowStamp: c, clock: clock, newRef: nonce, verify: verify}, nil
}
func subjectValid(s Subject) bool {
	return hex16.MatchString(s.Slot) && hex32.MatchString(s.ID) && hex64.MatchString(s.Fingerprint)
}
func (g *Gate) EnableChecked(subject Subject, scope, prior string, ttl time.Duration, ownerCurrent func() bool) (Grant, error) {
	if ownerCurrent == nil || !subjectValid(subject) || scope != g.machine || ttl < 30*time.Second || ttl > 5*time.Minute ||
		prior != "" && !hex64.MatchString(prior) {
		return Grant{}, bad
	}
	var granted Grant
	err := g.nowStamp.Within(subject, func() error {
		g.mu.Lock()
		defer g.mu.Unlock()
		if !ownerCurrent() {
			return bad
		}
		now := g.clock()
		// An explicit new grant must acknowledge the exact generation shown
		// to the owner. Never silently replace a live or closing lease.
		current := g.slots[subject.Slot]
		if current != nil {
			if current.grant.Bound != subject || prior != current.grant.Epoch ||
				current.revoked || current.current != nil ||
				(!current.spent && current.terminal == nil && now.Before(current.grant.Deadline)) {
				return bad
			}
		} else {
			last := ""
			if closed, ok := g.recent[subject]; ok && now.Before(closed.doneAt.Add(10*time.Minute)) {
				last = closed.epoch
			}
			if prior != last {
				return bad
			}
		}
		for slot, old := range g.slots {
			if slot != subject.Slot && old.current == nil && !old.revoked && !now.Before(old.grant.Deadline) {
				delete(g.slots, slot)
			}
		}
		if current == nil && len(g.slots) >= 20 {
			return bad
		}
		raw := g.newRef()
		if !hex32.MatchString(raw) {
			return bad
		}
		epoch := sha256.Sum256([]byte("OA-SSH-GRANT/1\x00" + scope + "\x00" + subject.Fingerprint + "\x00" + raw))
		after := Grant{subject, scope, hex.EncodeToString(epoch[:]), now.Add(ttl)}
		if after.Epoch == prior {
			return bad
		}
		g.slots[subject.Slot] = &bookEntry{grant: after}
		delete(g.recent, subject)
		granted = after
		return nil
	})
	return granted, err
}
func (g *Gate) Begin(r Request) (Public, error) {
	if !subjectValid(r.Bound) || r.Scope != g.machine || !hex64.MatchString(r.Epoch) || !hex32.MatchString(r.RequestID) ||
		len(r.Key) == 0 || len(r.Key) > 256 {
		return Public{}, bad
	}
	r.Key = bytes.Clone(r.Key)
	var b *bookEntry
	var ticket *entry
	var ctx context.Context
	var cancel context.CancelFunc
	var deadline time.Time
	var ref string
	err := g.nowStamp.Within(r.Bound, func() error {
		g.mu.Lock()
		defer g.mu.Unlock()
		b = g.slots[r.Bound.Slot]
		now := g.clock()
		if b == nil || b.spent || b.revoked || b.grant.Bound != r.Bound || b.grant.Epoch != r.Epoch || !now.Before(b.grant.Deadline) || b.current != nil {
			return bad
		}
		ref = g.newRef()
		if !hex32.MatchString(ref) {
			return bad
		}
		deadline = b.grant.Deadline
		if cap := now.Add(90 * time.Second); cap.Before(deadline) {
			deadline = cap
		}
		ctx, cancel = context.WithDeadline(context.Background(), deadline)
		ticket = &entry{ref: ref, deadline: deadline, ctx: ctx, stop: cancel}
		b.current = ticket
		b.spent = true
		return nil
	})
	if err != nil {
		return Public{}, err
	}
	// Preparation may block. The owner's revoke can cancel and invalidate this
	// exact ticket while it is waiting. Post-prepare checks are mandatory.
	i, p, e := g.sup.Prepare(ctx, ref, deadline, bytes.Clone(r.Key))
	if len(p.Certificate) < 4096 {
		p.Certificate = bytes.Clone(p.Certificate)
	} else {
		p.Certificate = nil
	}
	accepted := g.nowStamp.Within(r.Bound, func() error {
		g.mu.Lock()
		defer g.mu.Unlock()
		b2 := g.slots[r.Bound.Slot]
		now := g.clock()
		live := b2 != nil && b2 == b && b2.current == ticket && b2.grant.Epoch == r.Epoch && !b2.revoked && !ticket.closing &&
			now.Before(deadline) && ctx.Err() == nil
		if live && e == nil && i != nil && p.Ref == ref && p.Scope == g.machine && p.Principal == "oa-lease-"+ref && p.HostFingerprint == g.pin &&
			!p.Deadline.After(deadline) && now.Before(p.Deadline) && len(p.Certificate) > 0 && len(p.Certificate) < 4096 && g.verify(r.Bound, r.Key, p) {
			ticket.instance = i
			// SSH certificate restrictions end new handshakes, not established
			// sessions. The holder and Gate must both enforce the shorter deadline.
			ticket.deadline = now.Add(p.Deadline.Sub(now))
			return nil
		}
		if b2 == b && b2.current == ticket {
			if ticket.reason == "" {
				ticket.reason = "preparation_rejected"
			}
			ticket.closing = true
		}
		return bad
	})
	if accepted == nil {
		go func(d time.Duration) {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
			case <-t.C:
				cancel()
			}
			g.expire(r.Bound.Slot, ticket)
		}(ticket.deadline.Sub(g.clock()))
		return p, nil
	}
	cancel()
	if i != nil {
		done, err := i.Stop()
		if err != nil || !g.verifiedStop(r.Bound.Slot, ticket, done) {
			return Public{}, pending
		}
	}
	g.clear(r.Bound.Slot, ticket)
	if e != nil {
		return Public{}, unavailable
	}
	return Public{}, bad
}

// ViewCurrent reports only the canonical paired generation and prior expiry.
// A certificate or local transport handle is never returned from this view.
func (g *Gate) ViewCurrent(bound Subject) (View, error) {
	if !subjectValid(bound) {
		return View{}, bad
	}
	v := View{State: "none"}
	err := g.nowStamp.Within(bound, func() error {
		g.mu.Lock()
		defer g.mu.Unlock()
		b := g.slots[bound.Slot]
		now := g.clock()
		if b == nil || b.grant.Bound != bound {
			if rec, seen := g.recent[bound]; seen && now.Before(rec.doneAt.Add(10*time.Minute)) {
				v.Epoch = rec.epoch
				v.Closed = true
				v.Reason = rec.reason
				v.AdmissionClaimed = rec.admission
				if rec.admission {
					v.State = "closed"
				} else {
					v.State = "revoked_unused"
				}
			}
			return nil
		}
		v.Epoch = b.grant.Epoch
		v.Deadline = b.grant.Deadline
		if b.current != nil {
			v.Deadline = b.current.deadline
			v.Reason = b.current.reason
			v.AdmissionClaimed = b.current.claimed
			switch {
			case b.revoked || b.current.closing:
				v.State = "closing"
			case b.current.claimed:
				v.State = "admitted"
			case b.current.instance != nil:
				v.State = "prepared"
			default:
				v.State = "preparing"
			}
		} else if b.terminal != nil {
			v.State = "closed"
			v.Closed = true
			v.Reason = b.terminal.reason
			v.AdmissionClaimed = b.terminal.admission
		} else if b.spent {
			v.State = "spent"
		} else if !now.Before(b.grant.Deadline) {
			v.State = "expired"
		} else {
			v.State = "granted"
		}
		return nil
	})
	return v, err
}
func (g *Gate) Attach(bound Subject, scope, epoch, ref string) error {
	_, e := g.claim(bound, scope, epoch, ref, false)
	return e
}
func (g *Gate) AttachStream(bound Subject, scope, epoch, ref string) (Claim, error) {
	return g.claim(bound, scope, epoch, ref, true)
}
func (g *Gate) claim(bound Subject, scope, epoch, ref string, stream bool) (Claim, error) {
	if scope != g.machine || !subjectValid(bound) || !hex32.MatchString(ref) {
		return Claim{}, bad
	}
	var c Claim
	e := g.nowStamp.Within(bound, func() error {
		g.mu.Lock()
		defer g.mu.Unlock()
		b := g.slots[bound.Slot]
		if b == nil || b.revoked || b.grant.Bound != bound || b.grant.Epoch != epoch {
			return bad
		}
		item := b.current
		if item == nil || item.instance == nil || item.ref != ref || item.claimed || item.closing || !g.clock().Before(item.deadline) || item.ctx.Err() != nil {
			return bad
		}
		fixed, ok := item.instance.(FixedStream)
		if stream && !ok {
			return bad
		}
		item.claimed = true
		if e := item.instance.Claim(); e != nil {
			item.reason = "admission_unavailable"
			item.stop()
			return pending
		}
		c = Claim{Target: fixed, Deadline: item.deadline}
		return nil
	})
	return c, e
}

// Finish stops only this already-claimed exact instance. It remains valid even
// if the corresponding pairing was retired after admission.
func (g *Gate) Finish(bound Subject, scope, epoch, ref string) {
	if scope != g.machine {
		return
	}
	g.mu.Lock()
	b := g.slots[bound.Slot]
	if b == nil || b.grant.Bound != bound || b.grant.Epoch != epoch || b.current == nil ||
		b.current.ref != ref || !b.current.claimed {
		g.mu.Unlock()
		return
	}
	item := b.current
	if item.reason == "" {
		if g.clock().Before(item.deadline) {
			item.reason = "transport_ended"
		} else {
			item.reason = "lease_expired"
		}
	}
	item.stop()
	g.mu.Unlock()
}

// MarkWithdrawal is called only by the owner while holding the canonical
// slot boundary. It denies new claims immediately and initiates closure of
// the captured instance only. Verify the receipt outside that boundary.
func (g *Gate) MarkWithdrawal(bound Subject, prior string) (func() (bool, error), error) {
	if !subjectValid(bound) || !hex64.MatchString(prior) {
		return nil, bad
	}
	return g.mark(bound, prior, "owner_withdrew")
}

// MarkPairingInvalidated uses an exact old identity captured by the registry's
// own successful delete/revoke/rotation path under its canonical slot lock.
// It intentionally does not call Stamp, which may already reject that identity.
// Never populate it from an external caller or expose this as an agent action.
func (g *Gate) MarkPairingInvalidated(bound Subject) (func() (bool, error), error) {
	if !subjectValid(bound) {
		return nil, bad
	}
	return g.mark(bound, "", "pairing_changed")
}
func (g *Gate) mark(bound Subject, prior, reason string) (func() (bool, error), error) {
	g.mu.Lock()
	b := g.slots[bound.Slot]
	if b == nil || b.grant.Bound != bound || prior != "" && b.grant.Epoch != prior {
		g.mu.Unlock()
		return nil, bad
	}
	e := b.current
	if e == nil {
		evidence := b.terminal
		if evidence == nil {
			evidence = &closedEvidence{epoch: b.grant.Epoch, doneAt: g.clock(), reason: reason}
		}
		g.remember(b, evidence)
		delete(g.slots, bound.Slot)
		g.mu.Unlock()
		return func() (bool, error) { return true, nil }, nil
	}
	// A closing old realm blocks any replacement until observed stopped.
	b.revoked = true
	e.closing = true
	if e.reason == "" {
		e.reason = reason
	}
	e.stop()
	i := e.instance
	g.mu.Unlock()
	if i == nil {
		// No transport has been admitted. Preparation final check and independent
		// supervisor ownership are required before a late result can outlive revoke.
		return func() (bool, error) { return false, pending }, nil
	}
	done, err := i.Stop()
	return func() (bool, error) {
		if err != nil || !g.verifiedStop(bound.Slot, e, done) {
			return false, pending
		}
		return true, nil
	}, nil
}

// Retire is an internal marker/shutdown guard, not a caller-supplied action.
// Undrained observes only the local retained book. If a bound subject
// was already verified closed it no longer blocks another generation.
func (g *Gate) Undrained(bound *Subject) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, b := range g.slots {
		if b.current != nil && (bound == nil || b.grant.Bound == *bound) {
			return true
		}
	}
	return false
}
func (g *Gate) Retire() {
	g.mu.Lock()
	bound := make([]Subject, 0, len(g.slots))
	for _, entry := range g.slots {
		if !entry.revoked {
			bound = append(bound, entry.grant.Bound)
		}
	}
	g.mu.Unlock()
	for _, subject := range bound {
		if receipt, e := g.mark(subject, "", "entry_unavailable"); e == nil {
			go func() { _, _ = receipt() }()
		}
	}
}
func (g *Gate) Revoke(bound Subject, prior string) (bool, error) {
	verify, err := g.MarkWithdrawal(bound, prior)
	if err != nil {
		return false, err
	}
	return verify()
}
func (g *Gate) expire(slot string, e *entry) {
	g.mu.Lock()
	b := g.slots[slot]
	if b == nil || b.current != e || e.closing {
		g.mu.Unlock()
		return
	}
	e.closing = true
	if e.reason == "" {
		e.reason = "lease_expired"
	}
	i := e.instance
	g.mu.Unlock()
	if i == nil {
		return
	}
	done, err := i.Stop()
	if err == nil {
		g.verifiedStop(slot, e, done)
	}
}
func (g *Gate) clear(slot string, e *entry) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if b := g.slots[slot]; b != nil && b.current == e {
		evidence := &closedEvidence{epoch: b.grant.Epoch, doneAt: g.clock(), admission: e.claimed, reason: e.reason}
		if b.revoked {
			g.remember(b, evidence)
			delete(g.slots, slot)
		} else {
			b.current = nil
			if e.instance != nil || e.claimed {
				b.terminal = evidence
			}
		}
	}
}

// Hold a bounded short receipt only; the durable audit remains owner-only.
func (g *Gate) remember(b *bookEntry, evidence *closedEvidence) {
	now := g.clock()
	for key, result := range g.recent {
		if !now.Before(result.doneAt.Add(10 * time.Minute)) {
			delete(g.recent, key)
		}
	}
	if len(g.recent) >= 64 {
		var key Subject
		var oldest time.Time
		for f, v := range g.recent {
			if oldest.IsZero() || v.doneAt.Before(oldest) {
				oldest = v.doneAt
				key = f
			}
		}
		delete(g.recent, key)
	}
	g.recent[b.grant.Bound] = *evidence
}
func (g *Gate) verifiedStop(slot string, e *entry, done <-chan struct{}) bool {
	if done == nil {
		return false
	}
	if wait(done, 2*time.Second) {
		g.clear(slot, e)
		return true
	}
	// Observe legitimate late cleanup without opening new sessions meanwhile.
	go func() {
		if wait(done, 5*time.Minute) {
			g.clear(slot, e)
		}
	}()
	return false
}
func wait(ch <-chan struct{}, limit time.Duration) bool {
	if ch == nil {
		return false
	}
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-ch:
		return true
	case <-t.C:
		return false
	}
}
