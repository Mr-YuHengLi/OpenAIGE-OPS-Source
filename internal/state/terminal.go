package state

import "errors"

// Deliberately record connection lifecycle, never keystrokes, output or private keys.
func (st *Store) RecordTerminal(event string) error {
	switch event {
	case "opening", "failed", "connected", "closed":
	default:
		return ErrBad
	}
	for i := 0; i < 3; i++ {
		st.mu.RLock()
		head := st.head
		st.mu.RUnlock()
		_, e := st.event(head, "owner", "terminal."+event, "host", func(*commit) error { return nil })
		if !errors.Is(e, ErrConflict) {
			return e
		}
	}
	return ErrConflict
}
