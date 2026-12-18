package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

type terminalConfig struct {
	Port                         uint16
	User, KeyFile, HostPublicKey string
}

const (
	browserSSHProtocol                = "oa-terminal-v2"
	browserSSHTicketTTL               = 20 * time.Second
	browserSSHTicketCapacity          = 64
	browserSSHTicketPendingPerSession = 2
	browserSSHTicketIssuesPerWindow   = 6
	browserSSHTicketAuditInterval     = time.Minute
)

type browserSSHTicket struct {
	digest [sha256.Size]byte
	csrf   string
	until  time.Time
}

type browserSSHTicketLimit int

const (
	ticketAllowed browserSSHTicketLimit = iota
	ticketGlobalLimit
	ticketPendingLimit
	ticketRateLimit
	ticketPostSessionRejected
	ticketClaimRejected
	ticketOwnerBusy
	ticketSlotsBusy
	ticketLimitCount
)

func (limit browserSSHTicketLimit) auditReason() string {
	switch limit {
	case ticketGlobalLimit:
		return "ticket_global_limit"
	case ticketPendingLimit:
		return "ticket_pending_limit"
	case ticketRateLimit:
		return "ticket_issue_rate_limit"
	case ticketPostSessionRejected:
		return "ticket_post_session_rejected"
	case ticketClaimRejected:
		return "ticket_claim_rejected"
	case ticketOwnerBusy:
		return "terminal_owner_busy"
	case ticketSlotsBusy:
		return "terminal_slots_busy"
	default:
		return "ticket_limit"
	}
}

type browserSSHTicketBatch struct {
	pending []browserSSHTicket
	issued  []time.Time
}

type browserSSH struct {
	config             *ssh.ClientConfig
	address            string
	slots              chan struct{}
	mu                 sync.Mutex
	owners             map[string]bool
	tickets            map[string]*browserSSHTicketBatch
	lastTicketLimitLog [ticketLimitCount]time.Time
}

func loadBrowserSSH() (*browserSSH, error) {
	file := os.Getenv("OPS_TERMINAL_CONFIG")
	if file == "" {
		return nil, nil
	}
	if runtime.GOOS != "linux" {
		return nil, errors.New("requires Linux")
	}
	readPrivate := func(p string) ([]byte, error) {
		v, e := os.Lstat(p)
		allowed := os.FileMode(0600)
		d := os.Getenv("CREDENTIALS_DIRECTORY")
		if strings.HasPrefix(d, "/run/credentials/") && filepath.Dir(p) == filepath.Clean(d) {
			allowed = 0640
		}
		if e != nil || !v.Mode().IsRegular() || v.Mode().Perm()&^allowed != 0 || v.Size() > 32768 {
			return nil, errors.New("terminal file missing or not private")
		}
		return os.ReadFile(p)
	}
	data, e := readPrivate(file)
	if e != nil {
		return nil, e
	}
	var in terminalConfig
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF || in.Port == 0 || !handle.MatchString(in.User) || in.KeyFile != "terminal_key" {
		return nil, errors.New("invalid terminal config")
	}
	key, e := readPrivate(filepath.Join(filepath.Dir(file), in.KeyFile))
	if e != nil {
		return nil, e
	}
	signer, e := ssh.ParsePrivateKey(key)
	clear(key)
	if e != nil {
		return nil, errors.New("invalid terminal SSH identity")
	}
	host, _, options, rest, e := ssh.ParseAuthorizedKey([]byte(in.HostPublicKey))
	if e != nil || len(options) != 0 || len(rest) != 0 {
		return nil, errors.New("invalid pinned terminal host key")
	}
	return &browserSSH{config: &ssh.ClientConfig{User: in.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(host), HostKeyAlgorithms: []string{host.Type()}}, address: net.JoinHostPort("127.0.0.1", strconv.Itoa(int(in.Port))), slots: make(chan struct{}, 4), owners: make(map[string]bool)}, nil
}
func (b *browserSSH) connect(ctx context.Context) (*ssh.Client, error) {
	conn, e := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", b.address)
	if e != nil {
		return nil, e
	}
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	if e = conn.SetDeadline(time.Now().Add(8 * time.Second)); e != nil {
		conn.Close()
		return nil, e
	}
	c, ch, req, e := ssh.NewClientConn(conn, b.address, b.config)
	if e != nil {
		conn.Close()
		return nil, e
	}
	if e = conn.SetDeadline(time.Time{}); e != nil {
		conn.Close()
		return nil, e
	}
	return ssh.NewClient(c, ch, req), nil
}
func (a *console) validTerminalOwner(id, csrf string) bool {
	return a.terminalOwnerActivity(id, csrf, false)
}

// Passive status/output never extends a session. A successful non-empty input
// can refresh its idle deadline, but never its fixed login deadline.
func (a *console) terminalOwnerActivity(id, csrf string, touch bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	s, ok := a.sessions[id]
	if !ok || s.first || !now.Before(s.until) || now.Sub(s.last) >= 30*time.Minute || !same(s.csrf, csrf) {
		return false
	}
	if touch && now.Sub(s.last) >= 30*time.Second {
		s.last = now
		a.sessions[id] = s
	}
	return true
}

func (b *browserSSH) ticketRejectionShouldLogLocked(reason browserSSHTicketLimit, now time.Time) bool {
	if reason <= ticketAllowed || reason >= ticketLimitCount {
		return false
	}
	if last := b.lastTicketLimitLog[reason]; !last.IsZero() && now.Sub(last) < browserSSHTicketAuditInterval {
		return false
	}
	b.lastTicketLimitLog[reason] = now
	return true
}

func (b *browserSSH) auditTicketRejection(reason browserSSHTicketLimit, now time.Time) {
	b.mu.Lock()
	logRejection := b.ticketRejectionShouldLogLocked(reason, now)
	b.mu.Unlock()
	if logRejection {
		log.Printf("browser_ssh event=rejected reason=%s", reason.auditReason())
	}
}

// The map, candidate tickets, and accepted-issue history all have independent
// bounds. Consuming a ticket does not erase its issuance from the rate window.
func (b *browserSSH) issueTicket(owner, csrf string, now time.Time) (ticket string, limit browserSSHTicketLimit, logLimit bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	pending := 0
	cutoff := now.Add(-browserSSHTicketTTL)
	for id, batch := range b.tickets {
		batch.pending = slices.DeleteFunc(batch.pending, func(entry browserSSHTicket) bool { return !now.Before(entry.until) })
		batch.issued = slices.DeleteFunc(batch.issued, func(issued time.Time) bool { return !issued.After(cutoff) })
		if len(batch.pending) == 0 && len(batch.issued) == 0 {
			delete(b.tickets, id)
		}
		pending += len(batch.pending)
	}
	batch := b.tickets[owner]
	limit = ticketAllowed
	switch {
	case pending >= browserSSHTicketCapacity, batch == nil && len(b.tickets) >= browserSSHTicketCapacity:
		limit = ticketGlobalLimit
	case batch != nil && len(batch.issued) >= browserSSHTicketIssuesPerWindow:
		limit = ticketRateLimit
	case batch != nil && len(batch.pending) >= browserSSHTicketPendingPerSession:
		limit = ticketPendingLimit
	}
	if limit != ticketAllowed {
		return "", limit, b.ticketRejectionShouldLogLocked(limit, now)
	}
	if batch == nil {
		if b.tickets == nil {
			b.tickets = make(map[string]*browserSSHTicketBatch)
		}
		batch = &browserSSHTicketBatch{}
		b.tickets[owner] = batch
	}
	ticket = newToken()
	batch.pending = append(batch.pending, browserSSHTicket{digest: sha256.Sum256([]byte(ticket)), csrf: csrf, until: now.Add(browserSSHTicketTTL)})
	batch.issued = append(batch.issued, now)
	return ticket, ticketAllowed, false
}

func (b *browserSSH) consumeTicket(owner, ticket string, now time.Time) (string, bool) {
	if len(ticket) != 64 {
		return "", false
	}
	digest := sha256.Sum256([]byte(ticket))
	b.mu.Lock()
	defer b.mu.Unlock()
	batch := b.tickets[owner]
	if batch == nil {
		return "", false
	}
	for i, entry := range batch.pending {
		if now.Before(entry.until) && subtle.ConstantTimeCompare(entry.digest[:], digest[:]) == 1 {
			batch.pending = slices.Delete(batch.pending, i, i+1)
			return entry.csrf, true
		}
	}
	return "", false
}

func (a *console) serveBrowserSSH(w http.ResponseWriter, r *http.Request) {
	b := a.browserTerminal
	if b == nil {
		http.NotFound(w, r)
		return
	}
	if (r.Method != http.MethodPost && r.Method != http.MethodGet) || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Sec-Fetch-Site") == "cross-site" || !direct(r) {
		fail(w, 403, "SSH terminal origin rejected")
		return
	}
	c, e := r.Cookie(cookie)
	if e != nil {
		reason := ticketClaimRejected
		if r.Method == http.MethodPost {
			reason = ticketPostSessionRejected
		}
		b.auditTicketRejection(reason, time.Now())
		fail(w, 403, "SSH terminal session required")
		return
	}
	if r.Method == http.MethodPost {
		w.Header().Set("Cache-Control", "no-store")
		csrf := r.Header.Get("X-Ops-CSRF")
		if r.ContentLength != 0 || len(r.Header.Values("X-Ops-CSRF")) != 1 || len(csrf) != 64 || !a.validTerminalOwner(c.Value, csrf) {
			b.auditTicketRejection(ticketPostSessionRejected, time.Now())
			fail(w, 403, "SSH terminal session rejected")
			return
		}
		ticket, limit, logLimit := b.issueTicket(c.Value, csrf, time.Now())
		if limit != ticketAllowed {
			if logLimit {
				log.Printf("browser_ssh event=rejected reason=%s", limit.auditReason())
			}
			w.Header().Set("Retry-After", strconv.Itoa(int(browserSSHTicketTTL/time.Second)))
			fail(w, 429, "SSH terminal ticket capacity reached")
			return
		}
		reply(w, 200, struct {
			Ticket string `json:"ticket"`
		}{ticket})
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		b.auditTicketRejection(ticketClaimRejected, time.Now())
		fail(w, 403, "SSH terminal upgrade required")
		return
	}
	parts := strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",")
	if len(r.Header.Values("Sec-WebSocket-Protocol")) != 1 || len(parts) != 2 || strings.TrimSpace(parts[0]) != browserSSHProtocol {
		b.auditTicketRejection(ticketClaimRejected, time.Now())
		fail(w, 403, "SSH terminal protocol rejected")
		return
	}
	ticket, ok := strings.CutPrefix(strings.TrimSpace(parts[1]), "ticket.")
	if !ok {
		b.auditTicketRejection(ticketClaimRejected, time.Now())
		fail(w, 403, "SSH terminal ticket required")
		return
	}
	csrf, ok := b.consumeTicket(c.Value, ticket, time.Now())
	if !ok || !a.validTerminalOwner(c.Value, csrf) {
		b.auditTicketRejection(ticketClaimRejected, time.Now())
		fail(w, 403, "SSH terminal session rejected")
		return
	}
	b.mu.Lock()
	if b.owners[c.Value] {
		b.mu.Unlock()
		b.auditTicketRejection(ticketOwnerBusy, time.Now())
		fail(w, 409, "SSH terminal already active")
		return
	}
	select {
	case b.slots <- struct{}{}:
	default:
		b.mu.Unlock()
		b.auditTicketRejection(ticketSlotsBusy, time.Now())
		fail(w, 429, "SSH terminal capacity reached")
		return
	}
	b.owners[c.Value] = true
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.owners, c.Value); <-b.slots; b.mu.Unlock() }()
	audit := newToken()[:16]
	auditEvent := func(event, reason string) {
		// Only internal fixed reason codes. Never include protocol headers,
		// account credentials, terminal content, or raw library errors.
		log.Printf("browser_ssh event=%s session=%s reason=%s", event, audit, reason)
	}
	if !a.validTerminalOwner(c.Value, csrf) {
		auditEvent("rejected", "session_ended")
		fail(w, 403, "SSH terminal session rejected")
		return
	}

	ws, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{browserSSHProtocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		auditEvent("rejected", "upgrade_failed")
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(16384)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	client, e := b.connect(ctx)
	if e != nil {
		auditEvent("rejected", "ssh_connect_failed")
		ws.Close(websocket.StatusInternalError, "SSH authentication or host check failed")
		return
	}
	defer client.Close()
	startup := time.AfterFunc(8*time.Second, func() { _ = client.Close() })
	defer startup.Stop()
	s, e := client.NewSession()
	if e != nil {
		auditEvent("rejected", "ssh_session_failed")
		ws.Close(websocket.StatusInternalError, "SSH session unavailable")
		return
	}
	defer s.Close()
	stdin, e := s.StdinPipe()
	if e != nil {
		auditEvent("rejected", "ssh_stdin_failed")
		ws.Close(websocket.StatusInternalError, "SSH session unavailable")
		return
	}
	s.Stdout = terminalWriter{ctx, ws}
	s.Stderr = s.Stdout
	if !a.validTerminalOwner(c.Value, csrf) {
		auditEvent("rejected", "session_ended")
		ws.Close(websocket.StatusPolicyViolation, "SSH session revoked")
		return
	}
	if s.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{ssh.ECHO: 1, ssh.ICANON: 1, ssh.ISIG: 1}) != nil || s.Shell() != nil {
		auditEvent("rejected", "ssh_shell_failed")
		ws.Close(websocket.StatusInternalError, "SSH shell unavailable")
		return
	}
	if !startup.Stop() {
		auditEvent("rejected", "startup_timeout")
		return
	}
	auditEvent("opened", "ssh_ready")
	var endOnce sync.Once
	var inputEvents, resizeEvents atomic.Uint64
	finish := func(reason string) {
		endOnce.Do(func() {
			log.Printf("browser_ssh event=closed session=%s reason=%s input_events=%d resize_events=%d",
				audit, reason, inputEvents.Load(), resizeEvents.Load())
			cancel()
		})
	}
	defer finish("request_ended")
	activity := make(chan struct{}, 1)
	go func() {
		for {
			typ, data, e := ws.Read(ctx)
			if e != nil {
				reason := "client_io_failed"
				switch {
				case errors.Is(ctx.Err(), context.DeadlineExceeded):
					reason = "session_timeout"
				case ctx.Err() != nil:
					reason = "request_ended"
				case websocket.CloseStatus(e) == websocket.StatusNormalClosure || websocket.CloseStatus(e) == websocket.StatusGoingAway:
					reason = "client_closed"
				}
				finish(reason)
				return
			}
			if !a.validTerminalOwner(c.Value, csrf) {
				finish("session_ended")
				return
			}
			if typ == websocket.MessageBinary {
				if len(data) == 0 {
					continue
				}
				if n, e := stdin.Write(data); e != nil || n != len(data) {
					finish("ssh_stdin_failed")
					return
				}
				inputEvents.Add(1)
				if !a.terminalOwnerActivity(c.Value, csrf, true) {
					finish("session_ended")
					return
				}
				select {
				case activity <- struct{}{}:
				default:
				}
			} else {
				resize, ok := decodeBrowserSSHResize(data)
				if !ok {
					finish("invalid_resize")
					return
				}
				if s.WindowChange(resize.Rows, resize.Cols) != nil {
					finish("ssh_resize_failed")
					return
				}
				resizeEvents.Add(1)
			}
		}
	}()
	go func() {
		e := s.Wait()
		var exit *ssh.ExitError
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			finish("session_timeout")
		case ctx.Err() != nil:
			finish("request_ended")
		case e == nil:
			finish("ssh_exited")
		case errors.As(e, &exit):
			finish("ssh_exit_nonzero")
		default:
			finish("ssh_wait_failed")
		}
	}()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				finish("session_timeout")
			}
			return
		case <-activity:
			last = time.Now()
		case <-ticker.C:
			if !a.validTerminalOwner(c.Value, csrf) {
				finish("session_ended")
				return
			}
			if time.Since(last) > 3*time.Minute {
				finish("idle_timeout")
				return
			}
		}
	}
}

type browserSSHResize struct{ Cols, Rows int }

func decodeBrowserSSHResize(data []byte) (browserSSHResize, bool) {
	var resize browserSSHResize
	if len(data) > 100 {
		return resize, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&resize) != nil || dec.Decode(new(any)) != io.EOF ||
		resize.Cols < 20 || resize.Cols > 400 || resize.Rows < 5 || resize.Rows > 150 {
		return browserSSHResize{}, false
	}
	return resize, true
}

type terminalWriter struct {
	ctx context.Context
	ws  *websocket.Conn
}

func (w terminalWriter) Write(p []byte) (int, error) {
	ctx, cancel := context.WithTimeout(w.ctx, 5*time.Second)
	defer cancel()
	if err := w.ws.Write(ctx, websocket.MessageBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}
