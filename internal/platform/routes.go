package platform

// HTTP origins are operator-provisioned, same-machine Unix sockets only. Neither
// the website owner form nor an MCP payload can introduce a URL or socket path.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"openaige.dev/ops/internal/state"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var ErrOrigin = errors.New("站点服务未就绪或身份已改变")

type Origin struct {
	Site, Alias, Runtime string
	Peer                 LocalPeer
}
type Registry map[string]map[string]Origin

func (o Origin) Destination() state.Destination {
	// Restarting a service changes its PID. A new operator-pinned PID must still
	// present the approved stable site, account, runtime, alias and exact socket.
	b, _ := json.Marshal([]any{o.Site, o.Alias, o.Runtime, o.Peer.Path, o.Peer.UID})
	return state.Destination{Alias: o.Alias, Runtime: o.Runtime, Seal: fmt.Sprintf("%x", sha256.Sum256(b))}
}
func LoadRegistry(filename string) (Registry, error) {
	if !filepath.IsAbs(filename) || filepath.Clean(filename) != filename {
		return nil, ErrOrigin
	}
	resolved, e := filepath.EvalSymlinks(filename)
	if e != nil || resolved != filename {
		return nil, ErrOrigin
	}
	f, e := os.Open(filename)
	if e != nil {
		return nil, ErrOrigin
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 64<<10 {
		return nil, ErrOrigin
	}
	var entries []Origin
	decoder := json.NewDecoder(io.LimitReader(f, 65537))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&entries) != nil || decoder.Decode(new(any)) != io.EOF || len(entries) == 0 || len(entries) > 256 {
		return nil, ErrOrigin
	}
	reg := Registry{}
	seen := map[string]bool{}
	for _, o := range entries {
		if !state.ValidSiteID(o.Site) || !o.Destination().Valid() || o.Peer.PID < 2 || o.Peer.UID <= 0 ||
			o.Peer.Check() != nil || seen[o.Peer.Path] {
			return nil, ErrOrigin
		}
		if reg[o.Site] == nil {
			reg[o.Site] = map[string]Origin{}
		}
		if _, ok := reg[o.Site][o.Alias]; ok {
			return nil, ErrOrigin
		}
		reg[o.Site][o.Alias] = o
		seen[o.Peer.Path] = true
	}
	return reg, nil
}
func (reg Registry) Match(id string, to state.Destination) (Origin, bool) {
	o, ok := reg[id][to.Alias]
	return o, ok && o.Site == id && o.Destination() == to
}
func (reg Registry) Options(id string) []state.Destination {
	list := []state.Destination{}
	for _, o := range reg[id] {
		list = append(list, o.Destination())
	}
	slices.SortFunc(list, func(a, b state.Destination) int { return strings.Compare(a.Alias, b.Alias) })
	return list
}
func safeTarget(u *url.URL) bool {
	p := u.Path
	if len(p) > 2048 || len(u.RawQuery) > 2048 || !utf8.ValidString(p) || !strings.HasPrefix(p, "/") || u.IsAbs() || u.Host != "" ||
		u.Opaque != "" || u.Fragment != "" || strings.ContainsAny(p, "\\%") || strings.IndexFunc(p, unicode.IsControl) >= 0 ||
		strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") || strings.Contains(p, "//") ||
		(p != "/" && path.Clean(p) != strings.TrimSuffix(p, "/")) {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if strings.HasPrefix(part, ".") {
			return false
		}
	}
	_, e := url.ParseQuery(u.RawQuery)
	return e == nil
}

type OriginReply struct {
	MIME   string
	Status int
	Body   []byte
}

func (o Origin) Request(ctx context.Context, method string, u *url.URL) (OriginReply, error) {
	var empty OriginReply
	if !safeTarget(u) || (method != "GET" && method != "HEAD") {
		return empty, ErrOrigin
	}
	timed, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	// Build a clean request: preserve the path/query only, never credentials,
	// forwarded headers, browser cookies, target host or upgrade state.
	target := url.URL{Scheme: "http", Host: o.Site + ".localhost", Path: u.Path, RawQuery: u.RawQuery}
	req, e := http.NewRequestWithContext(timed, method, target.String(), nil)
	if e != nil {
		return empty, ErrOrigin
	}
	req.Header.Set("User-Agent", "Openaige-Preview/1")
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
		MaxResponseHeaderBytes: 16 << 10, ResponseHeaderTimeout: 3 * time.Second,
		DialContext: func(inner context.Context, _, _ string) (net.Conn, error) { return o.Peer.Connect(inner) }}
	defer transport.CloseIdleConnections()
	resp, e := transport.RoundTrip(req)
	if e != nil {
		return empty, ErrOrigin
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return OriginReply{Status: 404}, nil
	}
	if resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "" || resp.ContentLength > 4<<20 {
		return empty, ErrOrigin
	}
	typ, _, e := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if e != nil || !slices.Contains([]string{"text/html", "text/plain", "text/css", "application/json", "image/png", "image/jpeg", "image/webp", "image/gif"}, typ) {
		return empty, ErrOrigin
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, 4<<20+1))
	if e != nil || len(data) > 4<<20 {
		return empty, ErrOrigin
	}
	if strings.HasPrefix(typ, "text/") || typ == "application/json" {
		if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
			return empty, ErrOrigin
		}
		typ += "; charset=utf-8"
	}
	return OriginReply{MIME: typ, Status: 200, Body: data}, nil
}
func (o Origin) Ready(ctx context.Context) bool {
	r, e := o.Request(ctx, "GET", &url.URL{Path: "/"})
	return e == nil && r.Status == 200 && len(r.Body) > 0
}
