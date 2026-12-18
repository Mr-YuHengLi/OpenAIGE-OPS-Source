//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

const runtimeInstallDir = "/run/oa-runtime-install"
const runtimeInstallSocket = runtimeInstallDir + "/broker.sock"
const runtimeInstallStatusPath = "/api/runtimeinstall-status"
const runtimeInstallActionPath = "/api/runtimeinstall"

var runtimeInstallBusy = make(chan struct{}, 1)
var runtimeStatusBusy = make(chan struct{}, 1)
var runtimeCredentialUnit = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,96}[.]service$`)
var runtimeIDs = [...]string{"node-22.24.0", "node-26.15.0"}
var errRuntimeDisabled = errors.New("runtime install unavailable")

type runtimeInstallRow struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	State   string `json:"state"`
}

type runtimeInstallView struct {
	Enabled  bool                `json:"enabled"`
	Runtimes []runtimeInstallRow `json:"runtimes"`
}

func runtimeFixedID(id string) bool {
	for _, known := range runtimeIDs {
		if id == known {
			return true
		}
	}
	return false
}

func runtimeState(state string, status bool) bool {
	switch state {
	case "queued", "installing", "ready", "failed", "unavailable":
		return true
	case "available":
		return status
	}
	return false
}

// Decode a single object with distinct keys, rejecting extras at call sites.
func runtimeObject(b []byte) (map[string]json.RawMessage, bool) {
	r := json.NewDecoder(bytes.NewReader(b))
	first, e := r.Token()
	if e != nil || first != json.Delim('{') {
		return nil, false
	}
	m := make(map[string]json.RawMessage)
	for r.More() {
		key, e := r.Token()
		name, ok := key.(string)
		if e != nil || !ok || m[name] != nil || len(m) >= 4 {
			return nil, false
		}
		var raw json.RawMessage
		if r.Decode(&raw) != nil {
			return nil, false
		}
		m[name] = raw
	}
	close, e := r.Token()
	return m, e == nil && close == json.Delim('}') && r.Decode(new(any)) == io.EOF
}

func runtimeStatusRows(b []byte) ([]runtimeInstallRow, bool) {
	m, ok := runtimeObject(b)
	var schema int
	if !ok || len(m) != 2 || json.Unmarshal(m["schema"], &schema) != nil || schema != 1 {
		return nil, false
	}
	states, ok := runtimeObject(m["runtimes"])
	if !ok || len(states) != len(runtimeIDs) {
		return nil, false
	}
	rows := make([]runtimeInstallRow, 0, len(runtimeIDs))
	for _, id := range runtimeIDs {
		var state string
		if json.Unmarshal(states[id], &state) != nil || !runtimeState(state, true) {
			return nil, false
		}
		if state == "available" {
			state = "not_installed"
		}
		rows = append(rows, runtimeInstallRow{id, id[len("node-"):], state})
	}
	return rows, true
}

func runtimeDirectory() (int, error) {
	raw := os.Getenv("OA_RUNTIME_INSTALL_GID")
	gid, e := strconv.ParseUint(raw, 10, 31)
	if e != nil || gid == 0 || strconv.FormatUint(gid, 10) != raw || os.Geteuid() == 0 {
		return -1, errRuntimeDisabled
	}
	groups, e := os.Getgroups()
	if e != nil {
		return -1, errRuntimeDisabled
	}
	member := os.Getegid() == int(gid)
	for _, g := range groups {
		member = member || g == int(gid)
	}
	if !member {
		return -1, errRuntimeDisabled
	}
	fd, e := unix.Open(runtimeInstallDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, errRuntimeDisabled
	}
	var d, s unix.Stat_t
	if unix.Fstat(fd, &d) != nil || d.Uid != 0 || d.Gid != uint32(gid) || d.Mode&07777 != 0750 ||
		unix.Fstatat(fd, "broker.sock", &s, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		s.Mode&unix.S_IFMT != unix.S_IFSOCK || s.Mode&07777 != 0660 || s.Uid != 0 || s.Gid != uint32(gid) {
		unix.Close(fd)
		return -1, errRuntimeDisabled
	}
	return fd, nil
}

func runtimeCredential() (*os.File, error) {
	d := os.Getenv("CREDENTIALS_DIRECTORY")
	if filepath.Dir(d) != "/run/credentials" || !runtimeCredentialUnit.MatchString(filepath.Base(d)) {
		return nil, errRuntimeDisabled
	}
	fd, e := unix.Open(d, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, errRuntimeDisabled
	}
	defer unix.Close(fd)
	var parent unix.Stat_t
	if unix.Fstat(fd, &parent) != nil || (parent.Uid != 0 && parent.Uid != uint32(os.Geteuid())) || parent.Mode&0022 != 0 {
		return nil, errRuntimeDisabled
	}
	k, e := unix.Openat(fd, "runtime-owner-mac", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, errRuntimeDisabled
	}
	var st unix.Stat_t
	if unix.Fstat(k, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Mode&^uint32(unix.S_IFREG|0640) != 0 || st.Nlink != 1 || st.Size != 32 ||
		(st.Uid != 0 && st.Uid != uint32(os.Geteuid())) {
		unix.Close(k)
		return nil, errRuntimeDisabled
	}
	return os.NewFile(uintptr(k), "runtime-owner-mac"), nil
}

func runtimeReadRows(dir int) ([]runtimeInstallRow, bool) {
	fd, e := unix.Openat(dir, "status.json", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, false
	}
	f := os.NewFile(uintptr(fd), "runtime status")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0644 ||
		st.Uid != 0 || st.Nlink != 1 || st.Size > 1024 {
		return nil, false
	}
	raw, e := io.ReadAll(io.LimitReader(f, 1025))
	if e != nil || len(raw) > 1024 {
		return nil, false
	}
	return runtimeStatusRows(raw)
}

// A successful status probe with no proof cannot request an install.
func runtimeSession(ctx context.Context) (*net.UnixConn, *bufio.Reader, []byte, error) {
	d := net.Dialer{Timeout: 600 * time.Millisecond}
	raw, e := d.DialContext(ctx, "unix", runtimeInstallSocket)
	if e != nil {
		return nil, nil, nil, errRuntimeDisabled
	}
	c := raw.(*net.UnixConn)
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	sc, e := c.SyscallConn()
	if e != nil {
		return nil, nil, nil, errRuntimeDisabled
	}
	var peer *unix.Ucred
	var pe error
	if sc.Control(func(fd uintptr) {
		peer, pe = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}) != nil || pe != nil || peer == nil || peer.Uid != 0 || peer.Pid <= 1 {
		return nil, nil, nil, errRuntimeDisabled
	}
	if e = c.SetDeadline(time.Now().Add(900 * time.Millisecond)); e != nil {
		return nil, nil, nil, errRuntimeDisabled
	}
	reader := bufio.NewReaderSize(c, 256)
	line, e := reader.ReadSlice('\n')
	if e != nil || len(line) != 65 {
		return nil, nil, nil, errRuntimeDisabled
	}
	h := line[:64]
	challenge := make([]byte, 32)
	if n, e := hex.Decode(challenge, h); e != nil || n != 32 || hex.EncodeToString(challenge) != string(h) {
		return nil, nil, nil, errRuntimeDisabled
	}
	ok = true
	return c, reader, challenge, nil
}

func runtimeProof(secret, challenge []byte, runtime string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("openaige-runtime-owner-v1\x00"))
	mac.Write(challenge)
	mac.Write([]byte{0})
	mac.Write([]byte(runtime))
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *console) serveRuntimeInstall(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Path == runtimeInstallStatusPath
	h := r.Header
	fetch := h.Get("Sec-Fetch-Site")
	if r.Method != "POST" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Opaque != "" ||
		len(h.Values("Upgrade")) != 0 ||
		len(h.Values("Origin")) != 1 || h.Get("Origin") != "https://"+r.Host ||
		len(h.Values("Content-Type")) != 1 || h.Get("Content-Type") != "application/json" ||
		len(h.Values("Sec-Fetch-Site")) > 1 || (fetch != "" && fetch != "same-origin") ||
		len(h.Values("X-Ops-CSRF")) != 1 || len(h.Get("X-Ops-CSRF")) != 64 ||
		len(h.Values("Cookie")) != 1 || len(h.Values("Authorization")) != 0 {
		fail(w, 403, "来源或防伪标识无效")
		return
	}
	cookies, csrf := r.CookiesNamed(cookie), h.Get("X-Ops-CSRF")
	if len(cookies) != 1 || len(cookies[0].Value) != 64 || !a.validTerminalOwner(cookies[0].Value, csrf) {
		fail(w, 401, "请重新登录")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 384))
	m, ok := runtimeObject(raw)
	if e != nil || !ok {
		fail(w, 400, "版本请求不正确")
		return
	}
	var id string
	if status && len(m) != 0 || !status && (len(m) != 1 || json.Unmarshal(m["runtime"], &id) != nil || !runtimeFixedID(id)) {
		fail(w, 400, "版本请求不正确")
		return
	}
	unavailable := func() {
		if status {
			reply(w, 200, runtimeInstallView{Runtimes: []runtimeInstallRow{}})
		} else {
			reply(w, 503, map[string]string{"state": "unavailable"})
		}
	}
	if !direct(r) {
		unavailable()
		return
	}
	lane := runtimeInstallBusy
	if status {
		lane = runtimeStatusBusy
	}
	select {
	case lane <- struct{}{}:
		defer func() { <-lane }()
	default:
		fail(w, 429, "请求繁忙，请稍后重试")
		return
	}
	fd, e := runtimeDirectory()
	if e != nil {
		unavailable()
		return
	}
	defer unix.Close(fd)
	key, e := runtimeCredential()
	if e != nil {
		unavailable()
		return
	}
	defer key.Close()
	rows, ok := runtimeReadRows(fd)
	if !ok {
		unavailable()
		return
	}
	c, reader, challenge, e := runtimeSession(r.Context())
	if e != nil {
		unavailable()
		return
	}
	defer c.Close()
	stop := context.AfterFunc(r.Context(), func() { c.Close() })
	defer stop()
	if status {
		if !a.validTerminalOwner(cookies[0].Value, csrf) {
			fail(w, 401, "请重新登录")
			return
		}
		reply(w, 200, runtimeInstallView{Enabled: true, Runtimes: rows})
		return
	}
	var secret [33]byte
	defer clear(secret[:])
	n, e := io.ReadFull(key, secret[:])
	if n != 32 || e != io.ErrUnexpectedEOF {
		unavailable()
		return
	}
	if r.Context().Err() != nil || !a.validTerminalOwner(cookies[0].Value, csrf) {
		fail(w, 401, "请重新登录")
		return
	}
	if json.NewEncoder(c).Encode(map[string]string{"runtime": id, "proof": runtimeProof(secret[:32], challenge, id)}) != nil {
		unavailable()
		return
	}
	line, e := reader.ReadSlice('\n')
	out, ok := runtimeObject(line)
	var state string
	if e != nil || !ok || len(out) != 1 || json.Unmarshal(out["state"], &state) != nil || !runtimeState(state, false) {
		unavailable()
		return
	}
	if state == "unavailable" {
		unavailable()
		return
	}
	reply(w, 200, map[string]string{"state": state})
}
