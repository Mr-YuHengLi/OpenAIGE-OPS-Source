package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

type terminalConfig struct {
	Port                         uint16
	User, KeyFile, HostPublicKey string
}
type browserSSH struct {
	config  *ssh.ClientConfig
	address string
	slots   chan struct{}
	mu      sync.Mutex
	owners  map[string]bool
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
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	c, ch, req, e := ssh.NewClientConn(conn, b.address, b.config)
	if e != nil {
		conn.Close()
		return nil, e
	}
	conn.SetDeadline(time.Time{})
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
func (a *console) serveBrowserSSH(w http.ResponseWriter, r *http.Request) {
	b := a.browserTerminal
	if b == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Sec-Fetch-Site") == "cross-site" || !direct(r) {
		fail(w, 403, "SSH terminal origin rejected")
		return
	}
	parts := strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",")
	c, e := r.Cookie(cookie)
	if e != nil || len(parts) != 2 || strings.TrimSpace(parts[0]) != "oa-terminal-v1" {
		fail(w, 403, "SSH terminal session required")
		return
	}
	token := strings.TrimSpace(parts[1])
	csrf, ok := strings.CutPrefix(token, "csrf.")
	if !ok || len(csrf) != 64 || !a.validTerminalOwner(c.Value, csrf) {
		fail(w, 403, "SSH terminal session rejected")
		return
	}
	b.mu.Lock()
	if b.owners[c.Value] {
		b.mu.Unlock()
		fail(w, 409, "SSH terminal already active")
		return
	}
	select {
	case b.slots <- struct{}{}:
	default:
		b.mu.Unlock()
		fail(w, 429, "SSH terminal capacity reached")
		return
	}
	b.owners[c.Value] = true
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.owners, c.Value); <-b.slots; b.mu.Unlock() }()

	ws, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"oa-terminal-v1"}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(16384)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	client, e := b.connect(ctx)
	if e != nil {
		ws.Close(websocket.StatusInternalError, "SSH authentication or host check failed")
		return
	}
	defer client.Close()
	startup := time.AfterFunc(8*time.Second, func() { _ = client.Close() })
	defer startup.Stop()
	s, e := client.NewSession()
	if e != nil {
		ws.Close(websocket.StatusInternalError, "SSH session unavailable")
		return
	}
	defer s.Close()
	stdin, e := s.StdinPipe()
	if e != nil {
		return
	}
	s.Stdout = terminalWriter{ctx, ws}
	s.Stderr = s.Stdout
	if !a.validTerminalOwner(c.Value, csrf) || s.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{ssh.ECHO: 1, ssh.ICANON: 1, ssh.ISIG: 1}) != nil || s.Shell() != nil {
		ws.Close(websocket.StatusPolicyViolation, "SSH shell unavailable")
		return
	}
	if !startup.Stop() {
		return
	}
	audit := newToken()[:16]
	log.Printf("browser_ssh opened session=%s account=%s", audit, b.config.User)
	defer log.Printf("browser_ssh closed session=%s", audit)
	activity := make(chan struct{}, 1)
	go func() {
		defer cancel()
		for {
			typ, data, e := ws.Read(ctx)
			if e != nil {
				return
			}
			if !a.validTerminalOwner(c.Value, csrf) {
				return
			}
			if typ == websocket.MessageBinary {
				if len(data) == 0 {
					continue
				}
				if n, e := stdin.Write(data); e != nil || n != len(data) {
					return
				}
				if !a.terminalOwnerActivity(c.Value, csrf, true) {
					return
				}
				select {
				case activity <- struct{}{}:
				default:
				}
			} else {
				var resize struct{ Cols, Rows int }
				if len(data) > 100 || json.Unmarshal(data, &resize) != nil || resize.Cols < 20 || resize.Cols > 400 || resize.Rows < 5 || resize.Rows > 150 {
					return
				}
				if s.WindowChange(resize.Rows, resize.Cols) != nil {
					return
				}
			}
		}
	}()
	go func() { _ = s.Wait(); cancel() }()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-activity:
			last = time.Now()
		case <-ticker.C:
			if !a.validTerminalOwner(c.Value, csrf) || time.Since(last) > 3*time.Minute {
				return
			}
		}
	}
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
