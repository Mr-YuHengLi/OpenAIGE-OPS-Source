//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"

	"golang.org/x/sys/unix"
)

const rootEnrollmentPath = "/api/owner-root-ssh"

func dialRootEnrollment(c context.Context, _, _ string) (net.Conn, error) {
	d := net.Dialer{Timeout: time.Second}
	nc, e := d.DialContext(c, "unix", "/run/oa-root-enrollment/broker.sock")
	if e != nil {
		return nil, e
	}
	u := nc.(*net.UnixConn)
	raw, e := u.SyscallConn()
	if e != nil {
		u.Close()
		return nil, e
	}
	var verified bool
	e = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		verified = err == nil && cred.Uid == 0
	})
	if e != nil || !verified {
		u.Close()
		return nil, net.ErrClosed
	}
	return u, nil
}

var rootEnrollmentClient = &http.Client{Transport: &http.Transport{DialContext: dialRootEnrollment, DisableKeepAlives: true, MaxResponseHeaderBytes: 2048}, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (p *nativePortal) ownerRootEnrollment(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.RawQuery != "" || r.ContentLength < 1 || r.ContentLength > 10500 {
		fail(w, 400, "请求格式不正确")
		return
	}
	if _, ok := p.cloudOwner(r); !ok {
		fail(w, 403, "只有当前登录的所有者可以操作")
		return
	}
	body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 10500))
	if e != nil || !json.Valid(body) {
		fail(w, 400, "请求格式不正确")
		return
	}
	req, e := http.NewRequestWithContext(r.Context(), "POST", "http://oa-root-local/v1/authorization", bytes.NewReader(body))
	if e != nil {
		fail(w, 503, "管理员 SSH 服务暂不可用")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if _, ok := p.cloudOwner(r); !ok {
		fail(w, 403, "会话已失效")
		return
	}
	res, e := rootEnrollmentClient.Do(req)
	if e != nil {
		fail(w, 503, "管理员 SSH 服务暂不可用，请刷新列表核对")
		return
	}
	defer res.Body.Close()
	answer, e := io.ReadAll(io.LimitReader(res.Body, 65*1024))
	s := res.StatusCode
	if e != nil || !json.Valid(answer) || s != 200 && s != 400 && s != 403 && s != 409 && s != 503 {
		fail(w, 503, "服务结果未确认，请刷新列表核对")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(s)
	_, _ = w.Write(answer)
}
