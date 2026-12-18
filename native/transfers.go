package main

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const filePrefix = "/_download/"

type fileTicket struct {
	Path, Release, Filename, SourceSHA string
	database, sealed                   bool
	Size                               int64
	owner, host                        string
	expires                            time.Time
}

var uploadLanes = make(chan struct{}, 2)
var fileLanes = make(chan struct{}, 2)
var downloadDeadlineFailure boundedIOEvent

// The worker has checked the active release and the path. Bind the immutable
// file to this browser's session, not to a bearer URL or client-supplied path.
func (a *console) prepareDownload(w http.ResponseWriter, r *http.Request, out []byte) {
	var t fileTicket
	maximum := int64(256 << 20)
	if r.URL.Path == "/api/sealbackup" {
		maximum = 1025 << 20
	}
	c, err := r.Cookie(cookie)
	if err != nil || json.Unmarshal(out, &t) != nil || !revision.MatchString(t.Release) || !filepath.IsLocal(t.Path) || path.Clean(t.Path) != t.Path || strings.Contains(t.Path, "\\") || t.Size < 0 || (r.URL.Path != "/api/dbticket" && t.Size > maximum) {
		fail(w, 400, "文件信息异常")
		return
	}
	for _, part := range strings.Split(t.Path, "/") {
		if strings.HasPrefix(part, ".") {
			fail(w, 400, "路径无效")
			return
		}
	}
	t.database = r.URL.Path == "/api/dbticket"
	t.sealed = r.URL.Path == "/api/sealbackup"
	if t.database && (t.Path != t.Release || t.Size < 512 || !strings.HasSuffix(t.Filename, ".sqlite3") || !handle.MatchString(strings.TrimSuffix(t.Filename, ".sqlite3"))) {
		fail(w, 400, "数据库下载信息异常")
		return
	}
	if t.sealed && (t.Path != t.Release+".age" || !strings.HasPrefix(t.Filename, "OPS-") || !strings.HasSuffix(t.Filename, ".tar.gz.age") || !revision.MatchString(strings.TrimSuffix(strings.TrimPrefix(t.Filename, "OPS-"), ".tar.gz.age")) || !validKey(t.SourceSHA)) {
		fail(w, 400, "加密备份下载信息异常")
		return
	}
	if !t.database && !t.sealed {
		t.Filename = path.Base(t.Path)
	}
	now := time.Now()
	t.owner, t.host, t.expires = c.Value, r.Host, now.Add(15*time.Minute)
	key := newToken()
	a.mu.Lock()
	if a.downloads == nil {
		a.downloads = make(map[string]fileTicket)
	}
	for k, v := range a.downloads {
		if !now.Before(v.expires) || !a.validDownload(v, now) {
			delete(a.downloads, k)
		}
	}
	if len(a.downloads) >= 64 || !a.validDownload(t, now) {
		a.mu.Unlock()
		fail(w, 409, "下载已过期或请求过多，请稍后重试")
		return
	}
	a.downloads[key] = t
	a.mu.Unlock()
	result := map[string]any{"url": filePrefix + key, "size": t.Size}
	if t.sealed {
		result["sourceSHA"] = t.SourceSHA
		result["filename"] = t.Filename
	}
	reply(w, 200, result)
}

// Caller holds a.mu. A logout, forced password change, or revocation
// invalidates ticket reuse and the next read of a long-running transfer.
func (a *console) validDownload(t fileTicket, now time.Time) bool {
	s, ok := a.sessions[t.owner]
	return ok && !s.first && now.Before(s.until) && now.Sub(s.last) < 30*time.Minute && now.Before(t.expires)
}

type fileStream struct {
	file   *os.File
	active func() bool
}

func (f fileStream) Seek(n int64, whence int) (int64, error) { return f.file.Seek(n, whence) }
func (f fileStream) Read(b []byte) (int, error) {
	if !f.active() {
		return 0, errors.New("session ended")
	}
	return f.file.Read(b)
}

var _ io.ReadSeeker = fileStream{}

func (a *console) downloadFile(w http.ResponseWriter, r *http.Request, base string) {
	key := strings.TrimPrefix(r.URL.Path, filePrefix)
	c, err := r.Cookie(cookie)
	source := r.Header.Get("Sec-Fetch-Site")
	origin := r.Header.Get("Origin")
	if err != nil || len(key) != 64 || (source != "" && source != "same-origin" && source != "none") || (origin != "" && origin != "https://"+r.Host) {
		http.NotFound(w, r)
		return
	}
	a.mu.Lock()
	t, ok := a.downloads[key]
	allowed := ok && same(c.Value, t.owner) && r.Host == t.host && a.validDownload(t, time.Now())
	a.mu.Unlock()
	if !allowed {
		http.NotFound(w, r)
		return
	}
	if strings.Contains(r.Header.Get("Range"), ",") {
		w.WriteHeader(416)
		return
	}
	select {
	case fileLanes <- struct{}{}:
		defer func() { <-fileLanes }()
	default:
		fail(w, 429, "下载繁忙，请稍后重试")
		return
	}
	dir := filepath.Join(base, "releases", t.Release)
	if t.database {
		dir = filepath.Join(filepath.Dir(base), "data", "db")
	}
	if t.sealed {
		dir = filepath.Join(filepath.Dir(base), "data", ".sealed-backup")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer root.Close()
	name := filepath.FromSlash(t.Path)
	file, err := root.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != t.Size {
		http.NotFound(w, r)
		return
	}
	active := func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.validDownload(t, time.Now())
	}
	if !active() {
		http.NotFound(w, r)
		return
	}
	// Keep the standard server deadline for short responses; medium and
	// large authorized downloads can take longer on slow links.
	if t.Size > 8<<20 {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Minute)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			downloadDeadlineFailure.report("panel_download_deadline")
			fail(w, http.StatusServiceUnavailable, "下载暂不可用，请稍后重试")
			return
		}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": t.Filename}))
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	http.ServeContent(w, r, "", time.Time{}, fileStream{file, active})
}
