package accesspolicy

import (
	"context"
	"sync"
	"time"
)

// Sessions tracks server-owned handles for registered workers. A worker must
// acknowledge process and transport exit before FinishVerified; cancellation
// or a dropped network connection alone is not a close receipt.
type Sessions struct {
	mu    sync.Mutex
	slots map[string]*Session
}

type Session struct {
	owner      *Sessions
	id         Identity
	generation string
	ctx        context.Context
	kill       context.CancelFunc
	drained    chan struct{}
}

func (s *Session) Context() context.Context { return s.ctx }
func (t *Sessions) Register(now time.Time, a Approval, id Identity, target Target) (*Session, error) {
	deadline, e := a.SessionDeadline(now, id, target)
	if e != nil {
		return nil, e
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.slots[id.Slot] != nil || len(t.slots) >= 20 {
		return nil, ErrDenied
	}
	if t.slots == nil {
		t.slots = make(map[string]*Session)
	}
	ctx, kill := context.WithDeadline(context.Background(), deadline)
	if ctx.Err() != nil {
		kill()
		return nil, ErrDenied
	}
	h := &Session{owner: t, id: id, generation: a.Generation, ctx: ctx, kill: kill, drained: make(chan struct{})}
	t.slots[id.Slot] = h
	return h, nil
}
func (s *Session) FinishVerified() {
	t := s.owner
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.slots[s.id.Slot] != s {
		return
	}
	s.kill()
	delete(t.slots, s.id.Slot)
	close(s.drained)
}

// Stop applies only to the exact previous authorization. Store revoke must
// precede this call so no new admission can escape the close operation.
func (t *Sessions) Stop(ctx context.Context, id Identity, generation string) error {
	t.mu.Lock()
	h := t.slots[id.Slot]
	if h == nil || h.id != id || h.generation != generation {
		t.mu.Unlock()
		return nil
	}
	h.kill()
	drained := h.drained
	t.mu.Unlock()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
