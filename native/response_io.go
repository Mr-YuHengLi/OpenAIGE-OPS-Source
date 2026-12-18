package main

import (
	"log"
	"sync/atomic"
	"time"
)

// boundedIOEvent logs a constant event name, not user data or underlying errors.
// Separate call sites have independent budgets to avoid masking other events.
type boundedIOEvent struct {
	minute atomic.Int64
}

func (e *boundedIOEvent) report(name string) {
	now := time.Now().Unix() / 60
	old := e.minute.Load()
	if now > old && e.minute.CompareAndSwap(old, now) {
		log.Printf("io_failure event=%s", name)
	}
}

var responseEncodeFailure, responseWriteFailure boundedIOEvent
