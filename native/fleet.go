package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"openaige/ops/internal/fleetfeed"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxFleet = 32
const maxFleetBytes = 32 << 10

// The inventory is deliberately not an HTTP client, grant store, or command router.
type fleetEntry struct {
	Host  string `json:"host"`
	Label string `json:"label"`
	Pin   string `json:"pin,omitempty"`
	Bound int64  `json:"bound,omitempty"`
}
type fleetBook struct {
	mu sync.Mutex
}

func fleetValidHost(s string) bool {
	if len(s) > 253 || !hostname.MatchString(s) || s == domain || net.ParseIP(s) != nil {
		return false
	}
	last := s[strings.LastIndexByte(s, '.')+1:]
	return last != "localhost" && last != "local" && last != "internal" && last[0] >= 'a' && last[0] <= 'z'
}
func fleetValidLabel(s string) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= 40 &&
		!strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) })
}
func fleetDecode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
func fleetLoad(path string) ([]fleetEntry, []byte, error) {
	rows := []fleetEntry{}
	info, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return rows, []byte("[]"), nil
	}
	if e != nil {
		return nil, nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > maxFleetBytes || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, nil, errors.New("unsafe inventory file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	current, e := f.Stat()
	if e != nil || !os.SameFile(info, current) {
		return nil, nil, errors.New("inventory changed")
	}
	b, e := io.ReadAll(io.LimitReader(f, maxFleetBytes+1))
	if e != nil || len(b) > maxFleetBytes || fleetDecode(b, &rows) != nil || rows == nil || len(rows) > maxFleet {
		return nil, nil, errors.New("invalid inventory")
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if !fleetValidHost(r.Host) || !fleetValidLabel(r.Label) || seen[r.Host] || (r.Pin != "" && (!fleetfeed.IsDigest(r.Pin) || r.Bound <= 0 || seen[r.Pin])) || (r.Pin == "" && r.Bound != 0) {
			return nil, nil, errors.New("invalid entry")
		}
		seen[r.Host] = true
		if r.Pin != "" {
			seen[r.Pin] = true
		}
	}
	return rows, b, nil
}
func fleetSave(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".fleet-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (a *console) fleetAPI(w http.ResponseWriter, r *http.Request, op string, data []byte) {
	if !direct(r) || a.link == nil {
		fail(w, 403, "请从 OPS 正式入口登录")
		return
	}
	var q struct{ V, Label, Host, Revision, Pin string }
	if len(data) > 2048 || fleetDecode(data, &q) != nil {
		fail(w, 400, "登记格式无效")
		return
	}
	a.fleet.mu.Lock()
	defer a.fleet.mu.Unlock()
	path := filepath.Join(filepath.Dir(a.link.path), "instance-book.json")
	rows, b, e := fleetLoad(path)
	if e != nil {
		fail(w, 503, "实例清单暂不可用")
		return
	}
	rev := sumHex(b)
	if op == "fleet-list" {
		now := time.Now().Unix()
		reports := map[string]fleetReading{}
		for _, row := range rows {
			if row.Pin != "" {
				reports[row.Host] = readFleetReport(fleetfeed.Dir, row, now)
			}
		}
		reply(w, 200, map[string]any{"host": domain, "version": panelVersion, "checked": now, "revision": rev, "entries": rows, "reports": reports, "ttl": fleetfeed.TTL})
		return
	}
	if !same(q.Revision, rev) {
		fail(w, 409, "清单已更新，请刷新后再试")
		return
	}
	host := strings.ToLower(strings.TrimSpace(q.Host))
	label := strings.TrimSpace(q.Label)
	if !fleetValidHost(host) {
		fail(w, 400, "请输入独立的 HTTPS 域名，不带路径或端口")
		return
	}
	i := slices.IndexFunc(rows, func(r fleetEntry) bool { return r.Host == host })
	switch op {
	case "fleet-add":
		if !fleetValidLabel(label) {
			fail(w, 400, "名称应为 1 至 40 个可见字符")
			return
		}
		if i >= 0 {
			fail(w, 409, "这个域名已经登记")
			return
		}
		if len(rows) >= maxFleet {
			fail(w, 409, "实例清单已满")
			return
		}
		rows = append(rows, fleetEntry{Host: host, Label: label})
	case "fleet-bind":
		if i < 0 || rows[i].Pin != "" {
			fail(w, 409, "请先刷新实例状态")
			return
		}
		if !fleetfeed.IsDigest(q.Pin) {
			fail(w, 400, "需要完整的 64 位采集指纹")
			return
		}
		for _, other := range rows {
			if other.Pin == q.Pin {
				fail(w, 409, "每台实例需要独立指纹")
				return
			}
		}
		rows[i].Pin = q.Pin
		rows[i].Bound = time.Now().Unix()
	case "fleet-unbind":
		if i < 0 || rows[i].Pin == "" {
			fail(w, 409, "此实例未绑定采集身份")
			return
		}
		rows[i].Pin = ""
		rows[i].Bound = 0
	case "fleet-remove":
		if i < 0 {
			fail(w, 409, "这条登记已移除")
			return
		}
		rows = slices.Delete(rows, i, i+1)
	default:
		fail(w, 404, "操作不存在")
		return
	}
	slices.SortFunc(rows, func(x, y fleetEntry) int { return strings.Compare(x.Host, y.Host) })
	b, e = json.Marshal(rows)
	if e != nil || fleetSave(path, b) != nil {
		fail(w, 503, "未确认保存，请刷新核对")
		return
	}
	log.Printf("owner inventory action=%s host=%s revision=%.12s", op, host, sumHex(b))
	reply(w, 200, map[string]any{"revision": sumHex(b), "entries": rows})
}
