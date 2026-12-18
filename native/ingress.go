package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type directKey struct{}

func direct(r *http.Request) bool { return r.Context().Value(directKey{}) == true }
func listenPublic(s *http.Server) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return
	}
	f := os.NewFile(3, "oa-console.socket")
	l, e := net.FileListener(f)
	f.Close()
	if e != nil {
		log.Print("HTTPS socket unavailable: ", e)
		return
	}
	if filtered, ok := edgeListener(l); ok {
		l = filtered
	} else {
		l.Close()
		log.Print("unexpected or untrusted systemd listener")
		return
	}
	handler := s.Handler
	if os.Getenv("OPS_MANAGEMENT_HSTS") == "1" {
		handler = managementHSTS(handler, domain)
	}
	front := &http.Server{Handler: handler, TLSConfig: s.TLSConfig.Clone(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 45 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384,
		BaseContext: func(_ net.Listener) context.Context {
			return context.WithValue(context.Background(), directKey{}, true)
		}}
	go func() { log.Print("administrative HTTPS ready"); log.Print(front.ServeTLS(l, "", "")) }()
}

type tries struct {
	num   int
	until time.Time
}

// Called with the console mutex held after password verification completes.
// Read the current window here, not the snapshot taken before unlocking.
func recordPeerFailure(guards map[string]tries, peer string, completed time.Time) {
	item := guards[peer]
	if !completed.Before(item.until) {
		item = tries{until: completed.Add(time.Minute)}
	}
	item.num++
	guards[peer] = item
}

func (a *console) tryLogin(w http.ResponseWriter, r *http.Request, in loginInput, u account, now time.Time) bool {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(ip) == nil {
		fail(w, 403, "网络地址无效")
		return false
	}
	local := !direct(r)
	if a.guards == nil {
		a.guards = map[string]tries{}
	}
	for k, t := range a.guards {
		if !now.Before(t.until) {
			delete(a.guards, k)
		}
	}
	t := a.guards[ip]
	if (local && now.Before(a.block)) || (!local && (t.num >= 5 || len(a.guards) >= 2048)) {
		fail(w, 429, "登录尝试次数过多，请稍后再试")
		return false
	}
	// Cap public hash work in short windows instead of locking the account for a minute.
	if !local {
		if !now.Before(a.hashWindow) {
			a.hashWindow = now.Add(3 * time.Second)
			a.hashCount = 0
		}
		if a.hashCount >= 10 {
			fail(w, 429, "登录校验繁忙，请稍后重试")
			return false
		}
		a.hashCount++
	}
	proof := now.Before(a.deadline) && same(a.code, in.Code)
	approved := !local && (!u.First || same(ip, a.activateFrom))
	// Serialise expensive verification, never block an existing session on PBKDF2.
	a.mu.Unlock()
	valid := u.matches(in.Password)
	a.mu.Lock()
	current, e := loadAccount(a.path)
	if e != nil || current != u {
		fail(w, 409, "账号状态变化，请重试")
		return false
	}
	proof = proof && time.Now().Before(a.deadline) && same(a.code, in.Code)
	if (!proof && !approved) || !same(in.User, u.User) || !valid {
		if local {
			a.failures++
			if a.failures >= 5 {
				a.code = ""
				a.block = time.Now().Add(time.Minute)
			}
		} else {
			recordPeerFailure(a.guards, ip, time.Now())

		}
		log.Print("login denied")
		if local {
			fail(w, 401, "账号、密码或 SSH 登录码不正确，或登录码已过期")
		} else {
			fail(w, 401, "登录失败。请检查账号和密码，首次改密请使用开通时的网络。")
		}
		return false
	}
	delete(a.guards, ip)
	if proof {
		a.code = ""
	}
	return true
}

type loginInput struct{ Code, User, Password string }

func bootstrapIP() string {
	b, e := os.ReadFile("/etc/oa-ops/activate-from")
	if e != nil {
		return ""
	}
	v := strings.TrimSpace(string(b))
	if net.ParseIP(v) == nil {
		return ""
	}
	return v
}
