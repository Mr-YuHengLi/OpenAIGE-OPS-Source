package panel

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"openaige.dev/ops/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// Authenticated SSH transport test only. The in-memory peer runs no OS command.
type evidence struct {
	PTY, Resize, Closed atomic.Int32
	Input               chan string
}

func bench(t *testing.T, h *Handler) *evidence {
	t.Helper()
	sign := func() ssh.Signer {
		_, key, e := ed25519.GenerateKey(nil)
		if e != nil {
			t.Fatal(e)
		}
		s, e := ssh.NewSignerFromKey(key)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	host, identity := sign(), sign()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, p ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != "proof" || !bytes.Equal(p.Marshal(), identity.PublicKey().Marshal()) {
			return nil, platform.ErrTerminal
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	_, p, _ := net.SplitHostPort(l.Addr().String())
	port, _ := strconv.Atoi(p)
	h.EnableTerminal(&platform.Terminal{Port: port, User: "proof", Server: host.PublicKey(), Private: identity})
	v := &evidence{Input: make(chan string, 16)}
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(30 * time.Second))
				peer, channels, requests, e := ssh.NewServerConn(c, cfg)
				if e != nil {
					return
				}
				defer peer.Close()
				go ssh.DiscardRequests(requests)
				pending, ok := <-channels
				if !ok || pending.ChannelType() != "session" {
					return
				}
				ch, reqs, e := pending.Accept()
				if e != nil {
					return
				}
				defer ch.Close()
				go func() {
					for r := range reqs {
						switch r.Type {
						case "pty-req":
							v.PTY.Add(1)
							r.Reply(true, nil)
						case "window-change":
							v.Resize.Add(1)
							r.Reply(true, nil)
						case "shell":
							r.Reply(true, nil)
							io.WriteString(ch, "TERMINAL VISIBLE\r\n")
						default:
							r.Reply(false, nil)
						}
					}
				}()
				data, e := io.ReadAll(io.LimitReader(ch, 500))
				if e == nil || len(data) > 0 {
					v.Input <- string(data)
				}
				v.Closed.Add(1)
			}()
		}
	}()
	return v
}
func TestTerminalAuthorization(t *testing.T) {
	a := newLocal(t)
	a.login()
	h := a.service.Config.Handler.(*Handler)
	if code, _, _ := a.send("/api/terminal", struct{}{}, ""); code != 409 {
		t.Fatal("enabled without pinned credentials")
	}
	c := a.csrf
	a.csrf = ""
	if code, _, _ := a.send("/api/terminal", struct{}{}, ""); code != 403 {
		t.Fatal("missing csrf")
	}
	a.csrf = c
	if code, _, _ := a.send("/terminal", nil, ""); code != 403 {
		t.Fatal("unapproved connection")
	}
	_ = h
}
func TestTerminalInChromium(t *testing.T) {
	if os.Getenv("OPS_BROWSER_TEST") != "1" {
		t.Skip("set OPS_BROWSER_TEST=1 for isolated desktop and touch proof")
	}
	a := newLocal(t)
	h := a.service.Config.Handler.(*Handler)
	v := bench(t, h)
	command := exec.Command("python", "-X", "utf8", "-B", filepath.Join("..", "..", "tests", "terminal.py"))
	b, _ := json.Marshal([]string{a.service.URL, a.password})
	command.Stdin = bytes.NewReader(b)
	output, e := command.CombinedOutput()
	if e != nil {
		t.Fatal(e, string(output))
	}
	t.Log(string(output))
	for i, want := range []string{"alpha", "line1\rline2\r\x03", "line1\rline2\r\x03"} {
		select {
		case got := <-v.Input:
			if got != want {
				t.Fatal("input mismatch", i, fmt.Sprintf("%q", got))
			}
		case <-time.After(3 * time.Second):
			t.Fatal("session not revoked")
		}
	}
	if v.PTY.Load() != 3 || v.Closed.Load() != 3 || v.Resize.Load() < 3 {
		t.Fatal("pty lifecycle incomplete", v.PTY.Load(), v.Closed.Load(), v.Resize.Load())
	}
}
