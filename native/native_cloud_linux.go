//go:build linux

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	cloudfw "openaige.dev/cloud-firewall"
)

const publicBuildCloudIntegration = false

const cloudRoute = "/api/ops-cloud-firewall"

func cloudIsPath(path string) bool {
	return path == cloudRoute || path == cloudRoute+"/preview" || path == cloudRoute+"/apply"
}

func (p *nativePortal) cloudOwner(r *http.Request) (string, bool) {
	h := r.Header
	if !p.enabled() || len(p.cloudBinding) != 64 || r.Method != "GET" && r.Method != "POST" || len(h.Values("Authorization")) != 0 ||
		len(h.Values("Sec-Fetch-Site")) > 1 || (h.Get("Sec-Fetch-Site") != "" && h.Get("Sec-Fetch-Site") != "same-origin") ||
		len(h.Values("Origin")) > 1 || (len(h.Values("Origin")) != 0 && h.Get("Origin") != "https://"+p.host) ||
		(r.Method == "POST" && (len(h.Values("Origin")) != 1 || len(h.Values("Content-Type")) != 1 || h.Get("Content-Type") != "application/json")) ||
		len(h.Values("X-Ops-CSRF")) != 1 || len(h.Get("X-Ops-CSRF")) != 64 ||
		len(h.Values("Cookie")) != 1 {
		return "", false
	}
	cookies := r.CookiesNamed(cookie)
	if len(cookies) != 1 || len(cookies[0].Value) != 64 || !p.account.validTerminalOwner(cookies[0].Value, h.Get("X-Ops-CSRF")) {
		return "", false
	}
	key := hmac.New(sha256.New, []byte(p.cloudBinding))
	key.Write([]byte("openaige:cloud-firewall:owner-session:"))
	key.Write([]byte(cookies[0].Value))
	return hex.EncodeToString(key.Sum(nil)), true
}

// Separate production config is root-owned and read once at service startup.
// This release has NO writer. The isolated test can inject one only in its
// distinct test binary after nativeLab establishes a synthetic owner console.
func cloudReadOnly() *cloudfw.Service {
	if !publicBuildCloudIntegration {
		return nil
	}
	const base = "/etc/openaige-ops" // preserve an already approved reader across a UI release
	const path = base + "/cloud-readonly.json"
	dir, e := os.Lstat(base)
	if e != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 || dir.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil
	}
	real, e := filepath.EvalSymlinks(base)
	if e != nil || real != base {
		return nil
	}
	fd, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil
	}
	defer fd.Close()
	fi, e := fd.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0644 || fi.Size() > 768 || fi.Sys().(*syscall.Stat_t).Uid != 0 ||
		fi.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil
	}
	dec := json.NewDecoder(io.LimitReader(fd, 769))
	dec.DisallowUnknownFields()
	var cfg struct{ Region, Instance, Group, Role string }
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || strings.TrimSpace(cfg.Region) == "" {
		return nil
	}
	rpc, e := cloudfw.InstanceRoleRPC(cfg.Region, cfg.Role)
	if e != nil {
		return nil
	}
	svc, e := cloudfw.New(cloudfw.Config{Region: cfg.Region, Instance: cfg.Instance}, cloudfw.Alibaba{RPC: rpc, ReadGroup: cfg.Group, OnlyRules: true}, nil)
	if e != nil || !strings.HasPrefix(cfg.Group, "sg-") || len(cfg.Group) < 9 {
		return nil
	}
	return svc
}
func (p *nativePortal) cloudAPI(w http.ResponseWriter, r *http.Request) {
	if p.cloudHandler == nil {
		if _, ok := p.cloudOwner(r); !ok {
			fail(w, 401, "需要有效的所有者会话")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if r.Method == "GET" && r.URL.Path == cloudRoute {
			_ = json.NewEncoder(w).Encode(map[string]string{"Connection": "not_configured"})
		} else {
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]string{"Code": "cloud_scope_not_verified"})
		}
		return
	}
	p.cloudHandler.ServeHTTP(w, r)
}

func cloudLocalIPC(owner cloudfw.Guard) http.Handler {
	if !publicBuildCloudIntegration {
		return nil
	}
	const socket = "/run/oa-security-group-broker/sg.sock"
	fi, e := os.Lstat(socket)
	if e != nil || fi.Mode()&os.ModeSocket == 0 {
		return nil
	}
	u, e := user.Lookup("oa-security-group-broker")
	if e != nil {
		return nil
	}
	uid, e := strconv.ParseUint(u.Uid, 10, 32)
	if e != nil || uint32(uid) != fi.Sys().(*syscall.Stat_t).Uid {
		return nil
	}
	h, e := cloudfw.UnixPanel(socket, uint32(uid), owner)
	if e != nil {
		return nil
	}
	return h
}
