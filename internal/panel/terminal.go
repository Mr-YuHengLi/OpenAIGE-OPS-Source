package panel

import (
	"context"
	"encoding/json"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
	"net/http"
	"openaige.dev/ops/internal/owner"
	"openaige.dev/ops/internal/platform"
	"strings"
	"sync"
	"time"
)

type ticket struct {
	Token, Value string
	Until        time.Time
}
type terminals struct {
	sync.Mutex
	config *platform.Terminal
	active map[string]context.CancelFunc
	issued map[string]ticket
}

func (h *Handler) EnableTerminal(local *platform.Terminal) {
	h.terminal.config = local
	h.terminal.active = make(map[string]context.CancelFunc)
	h.terminal.issued = make(map[string]ticket)
}
func (h *Handler) terminalStatus(w http.ResponseWriter, r *http.Request) {
	if !h.terminal.config.Valid() {
		reply(w, 200, map[string]any{"Available": false})
		return
	}
	c := h.terminal.config
	reply(w, 200, map[string]any{"Available": true, "User": c.User, "HostKey": ssh.FingerprintSHA256(c.Server)})
}
func (h *Handler) terminalTicket(w http.ResponseWriter, r *http.Request) {
	if !h.terminal.config.Valid() {
		problem(w, 409, "本机 SSH 尚未配置")
		return
	}
	c, _ := r.Cookie(cookie)
	t := &h.terminal
	t.Lock()
	defer t.Unlock()
	if _, exists := t.active[c.Value]; exists {
		problem(w, 409, "此会话已有终端")
		return
	}
	for k, v := range t.issued {
		if time.Now().After(v.Until) {
			delete(t.issued, k)
		}
	}
	token := owner.Random()
	t.issued[c.Value] = ticket{c.Value, token, time.Now().Add(20 * time.Second)}
	reply(w, 200, map[string]string{"Ticket": token})
}
func (t *terminals) revoke(token string) {
	t.Lock()
	defer t.Unlock()
	delete(t.issued, token)
	if cancel := t.active[token]; cancel != nil {
		cancel()
	}
}
func (t *terminals) claim(ctx context.Context, cookie, protocol string) (context.Context, func(), bool) {
	t.Lock()
	defer t.Unlock()
	ticket, ok := t.issued[cookie]
	delete(t.issued, cookie)
	parts := strings.Split(protocol, ",")
	if !ok || time.Now().After(ticket.Until) || len(parts) != 2 || strings.TrimSpace(parts[0]) != "ops.terminal.v1" || strings.TrimSpace(parts[1]) != "access."+ticket.Value || t.active[cookie] != nil {
		return ctx, nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Minute)
	t.active[cookie] = cancel
	return ctx, func() { cancel(); t.Lock(); delete(t.active, cookie); t.Unlock() }, true
}

type output struct {
	conn *websocket.Conn
	ctx  context.Context
}

func (p output) Write(b []byte) (int, error) {
	ctx, cancel := context.WithTimeout(p.ctx, 6*time.Second)
	defer cancel()
	if e := p.conn.Write(ctx, websocket.MessageBinary, b); e != nil {
		return 0, e
	}
	return len(b), nil
}
func (h *Handler) socket(w http.ResponseWriter, r *http.Request, origin string) {
	if !h.terminal.config.Valid() || r.Method != "GET" || r.URL.RawQuery != "" || r.Header.Get("Origin") != origin {
		problem(w, 403, "无权打开终端")
		return
	}
	c, e := r.Cookie(cookie)
	if e != nil {
		problem(w, 401, "请先登录")
		return
	}
	if _, ok := h.auth.Check(c.Value, false); !ok {
		problem(w, 401, "请重新登录")
		return
	}
	ctx, done, ok := h.terminal.claim(r.Context(), c.Value, r.Header.Get("Sec-WebSocket-Protocol"))
	if !ok {
		problem(w, 403, "请从面板重新打开终端")
		return
	}
	defer done()
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"ops.terminal.v1"}})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(16384)
	if e := h.store.RecordTerminal("opening"); e != nil {
		return
	}
	session, e := h.terminal.config.Start(ctx, output{conn, ctx})
	if e != nil {
		_ = h.store.RecordTerminal("failed")
		return
	}
	defer session.Close()
	defer h.store.RecordTerminal("closed")
	if _, ok = h.auth.Check(c.Value, false); !ok || h.store.RecordTerminal("connected") != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = session.Wait(); cancel() }()
	go func() {
		timer := time.NewTicker(2 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if _, ok := h.auth.Check(c.Value, false); !ok {
					cancel()
					return
				}
			}
		}
	}()
	go func() { <-ctx.Done(); session.Close() }()
	for {
		read, stop := context.WithTimeout(ctx, 15*time.Minute)
		kind, data, err := conn.Read(read)
		stop()
		if err != nil {
			return
		}
		if _, ok = h.auth.Check(c.Value, true); !ok {
			return
		}
		if kind == websocket.MessageText {
			var dims struct{ Rows, Cols int }
			if len(data) > 80 || json.Unmarshal(data, &dims) != nil || session.Resize(dims.Rows, dims.Cols) != nil {
				return
			}
		} else if len(data) > 0 {
			if _, e = session.Input.Write(data); e != nil {
				return
			}
		}
	}
}
