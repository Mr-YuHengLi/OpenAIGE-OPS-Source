// Package owner manages local panel credentials. No cloud login or server password is used.
package owner

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"sync"
	"time"
)

const iterations = 600000

var (
	ErrLocked   = errors.New("尝试过多，请稍后再试")
	ErrInvalid  = errors.New("账号或密码错误")
	userPattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$")
)

type credential struct {
	User           string
	Salt, Verifier []byte
	Iterations     int
}
type Ticket struct {
	Token, CSRF string
	Expires     time.Time
	Seen        time.Time
}
type Login struct{ User, Password string }
type Service struct {
	// Keep password verification serialized without blocking existing sessions.
	loginMu  sync.Mutex
	mu       sync.Mutex
	owner    credential
	sessions map[string]Ticket
	next     time.Time
	attempts int
	now      func() time.Time
}

func Random() string {
	key := make([]byte, 32)
	rand.Read(key)
	return base64.RawURLEncoding.EncodeToString(key)
}
func NewCredential(user, password string) ([]byte, error) {
	if !userPattern.MatchString(user) || len(password) < 14 || len(password) > 512 {
		return nil, errors.New("请提供账号与 14–512 字节的独立强密码")
	}
	salt := make([]byte, 32)
	rand.Read(salt)
	v, e := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if e != nil {
		return nil, e
	}
	return json.Marshal(credential{user, salt, v, iterations})
}
func Open(owner []byte) (*Service, error) {
	var c credential
	if json.Unmarshal(owner, &c) != nil || !userPattern.MatchString(c.User) || len(c.Verifier) != 32 || len(c.Salt) != 32 || c.Iterations != iterations {
		return nil, errors.New("无效的本机管理账号")
	}
	return &Service{owner: c, now: time.Now, sessions: make(map[string]Ticket)}, nil
}
func (a *Service) Login(input Login) (Ticket, error) {
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	now := a.now()
	if now.Before(a.next) {
		return Ticket{}, ErrLocked
	}
	if len(input.Password) > 512 {
		return Ticket{}, ErrInvalid
	}
	v, e := pbkdf2.Key(sha256.New, input.Password, a.owner.Salt, a.owner.Iterations, 32)
	if e != nil || subtle.ConstantTimeCompare(v, a.owner.Verifier) != 1 || input.User != a.owner.User {
		a.attempts++
		if a.attempts >= 5 {
			a.next = now.Add(time.Minute)
			a.attempts = 0
		}
		return Ticket{}, ErrInvalid
	}
	a.attempts = 0
	a.mu.Lock()
	defer a.mu.Unlock()
	var oldest string
	for key, t := range a.sessions {
		if !active(t, now) {
			delete(a.sessions, key)
			continue
		}
		if oldest == "" || t.Seen.Before(a.sessions[oldest].Seen) {
			oldest = key
		}
	}
	if len(a.sessions) >= 8 {
		delete(a.sessions, oldest)
	}
	t := Ticket{Random(), Random(), now.Add(8 * time.Hour), now}
	a.sessions[t.Token] = t
	return t, nil
}
func active(t Ticket, now time.Time) bool {
	return now.Before(t.Expires) && !now.Before(t.Seen) && now.Sub(t.Seen) < 30*time.Minute
}
func (a *Service) Check(token string, touch bool) (Ticket, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.sessions[token]
	now := a.now()
	if !ok || !active(t, now) {
		delete(a.sessions, token)
		return Ticket{}, false
	}
	if touch {
		t.Seen = now
		a.sessions[token] = t
	}
	return t, true
}
func (a *Service) Logout(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, token)
}
func (a *Service) User() string { return a.owner.User }
