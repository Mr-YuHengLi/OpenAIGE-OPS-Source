//go:build linux

package cloudfirewall

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const localAuthority = "ops-sg.internal"
const localPath = "/api/ops-cloud-firewall"
const localActor = "X-Oa-Owner-Binding"

type peerKey struct{}

func peer(c *net.UnixConn, uid uint32) bool {
	raw, e := c.SyscallConn()
	if e != nil {
		return false
	}
	var ok bool
	if raw.Control(func(fd uintptr) {
		u, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		ok = e == nil && u != nil && u.Uid == uid && u.Pid > 0
	}) != nil {
		return false
	}
	return ok
}
func binding(x string) bool {
	if len(x) != 64 {
		return false
	}
	_, e := hex.DecodeString(x)
	return e == nil
}
func portableError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"Code": code})
}
func endpoint(r *http.Request) bool {
	return r.URL.RawPath == "" && r.URL.RawQuery == "" && !r.URL.ForceQuery && !r.URL.IsAbs() && r.URL.Opaque == "" &&
		(r.Method == "GET" && r.URL.Path == localPath || r.Method == "POST" && (r.URL.Path == localPath+"/preview" || r.URL.Path == localPath+"/apply"))
}

func UnixPanel(path string, brokerUID uint32, owner Guard) (http.Handler, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 100 || brokerUID == 0 ||
		brokerUID == uint32(os.Geteuid()) || os.Geteuid() == 0 || owner == nil {
		return nil, ErrScope
	}
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: time.Second}
			c, e := d.DialContext(ctx, "unix", path)
			if e != nil {
				return nil, e
			}
			u, ok := c.(*net.UnixConn)
			if !ok || !peer(u, brokerUID) {
				c.Close()
				return nil, ErrScope
			}
			return c, nil
		}, ResponseHeaderTimeout: 25 * time.Second, MaxResponseHeaderBytes: 4096}
	client := &http.Client{Transport: tr, Timeout: 26 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, ok := owner(r)
		if !ok || !binding(actor) {
			portableError(w, 401, "owner_required")
			return
		}
		if !endpoint(r) {
			portableError(w, 404, "invalid_local_request")
			return
		}
		var src io.Reader
		if r.Method == "POST" {
			b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
			if e != nil {
				portableError(w, 400, "rule_not_supported")
				return
			}
			src = bytes.NewReader(b)
		}
		req, e := http.NewRequestWithContext(r.Context(), r.Method, "http://"+localAuthority+r.URL.Path, src)
		if e != nil {
			portableError(w, 500, "cloud_unavailable")
			return
		}
		if current, valid := owner(r); !valid || current != actor {
			portableError(w, 401, "owner_required")
			return
		}
		req.Header.Set(localActor, actor)
		if src != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, e := client.Do(req)
		if e != nil {
			// Never auto-retry a confirmation. An interrupted response can mean applied.
			if r.URL.Path == localPath+"/apply" {
				portableError(w, 409, "cloud_outcome_not_verified_refresh")
				return
			}
			if r.Method == "GET" && errors.Is(e, syscall.ENOENT) {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				_ = json.NewEncoder(w).Encode(map[string]string{"Connection": "not_configured"})
				return
			}
			portableError(w, 502, "cloud_unavailable")
			return
		}
		defer resp.Body.Close()
		body, e := io.ReadAll(io.LimitReader(resp.Body, 2<<20+1))
		if e != nil || len(body) > 2<<20 || !json.Valid(body) ||
			(resp.StatusCode != 200 && (resp.StatusCode < 400 || resp.StatusCode > 599)) {
			code := "cloud_unavailable"
			if r.URL.Path == localPath+"/apply" {
				code = "cloud_outcome_not_verified_refresh"
			}
			portableError(w, 502, code)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
	}), nil
}
