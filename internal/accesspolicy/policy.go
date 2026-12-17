// Package accesspolicy models durable owner approvals independently of short SSH sessions.
package accesspolicy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"time"
)

const (
	SessionLifetime = 90 * time.Second
	DefaultTermDays = 7
)

var (
	ErrDenied  = errors.New("no current owner approval for this identity and scope")
	ErrInvalid = errors.New("invalid owner approval")
	hex16      = regexp.MustCompile("^[a-f0-9]{16}$")
	hex32      = regexp.MustCompile("^[a-f0-9]{32}$")
	hex64      = regexp.MustCompile("^[a-f0-9]{64}$")
	siteID     = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
	beijing    = time.FixedZone("UTC+08", 8*3600)
)

// Identity identifies the current paired generation. Re-pairing invalidates
// approvals even if the agent elects to reuse a public key.
type Identity struct{ Slot, Pairing, Fingerprint string }
type Target struct{ Kind, ID string }
type Permissions struct{ Read, Write, SSH bool }
type Approval struct {
	Identity    Identity
	Target      Target
	Permissions Permissions
	Generation  string
	GrantedAt   int64
	ExpiresAt   int64
	Persistent  bool
	RevokedAt   int64
}

type Action uint8

const (
	Read Action = iota + 1
	Write
	SSH
)

func IdentityFor(slot, pairing string, key ed25519.PublicKey) (Identity, error) {
	if len(key) != ed25519.PublicKeySize || !hex16.MatchString(slot) || !hex32.MatchString(pairing) {
		return Identity{}, ErrInvalid
	}
	digest := sha256.Sum256(key)
	return Identity{slot, pairing, hex.EncodeToString(digest[:])}, nil
}

func DefaultExpiration(now time.Time) time.Time {
	local := now.In(beijing).AddDate(0, 0, DefaultTermDays)
	return time.Date(local.Year(), local.Month(), local.Day(), 23, 59, 0, 0, beijing)
}

// Valid checks the persisted record, not the runtime isolation. In particular,
// the caller still needs a registered per-site binding and a runtime capable
// of enforcing the selected restrictions. Never treat a broad shell as read-only.
func (a Approval) Valid() bool {
	if !hex16.MatchString(a.Identity.Slot) || !hex32.MatchString(a.Identity.Pairing) ||
		!hex64.MatchString(a.Identity.Fingerprint) || !hex64.MatchString(a.Generation) ||
		a.GrantedAt <= 0 || a.RevokedAt < 0 || a.RevokedAt != 0 && a.RevokedAt < a.GrantedAt ||
		!a.Permissions.Read || a.Permissions.SSH && !a.Permissions.Write {
		return false
	}
	if !(a.Target.Kind == "site" && siteID.MatchString(a.Target.ID) ||
		a.Target.Kind == "workspace" && hex32.MatchString(a.Target.ID)) {
		return false
	}
	if a.Persistent {
		return a.ExpiresAt == 0
	}
	return a.ExpiresAt > a.GrantedAt && a.ExpiresAt <= 253402300799
}

func (a Approval) Authorize(now time.Time, current Identity, target Target, action Action) error {
	t := now.Unix()
	if !a.Valid() || a.Identity != current || a.Target != target || a.RevokedAt != 0 ||
		t < a.GrantedAt || !a.Persistent && t >= a.ExpiresAt {
		return ErrDenied
	}
	switch action {
	case Read:
		if a.Permissions.Read {
			return nil
		}
	case Write:
		if a.Permissions.Write {
			return nil
		}
	case SSH:
		if a.Permissions.SSH {
			return nil
		}
	}
	return ErrDenied
}

// SessionDeadline caps a newly issued child session at the owner-selected
// expiration. It never extends the durable authorization.
func (a Approval) SessionDeadline(now time.Time, current Identity, target Target) (time.Time, error) {
	if err := a.Authorize(now, current, target, SSH); err != nil {
		return time.Time{}, err
	}
	end := now.Add(SessionLifetime)
	if !a.Persistent {
		expiry := time.Unix(a.ExpiresAt, 0)
		if expiry.Before(end) {
			end = expiry
		}
	}
	return end, nil
}
