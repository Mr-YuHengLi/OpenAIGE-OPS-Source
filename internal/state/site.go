package state

import (
	"encoding/json"
	"errors"
	"net"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxQuotaMiB  = 8192
	MaxFile      = 10 << 20
	MaxFiles     = 4096
	MaxSiteCount = 256
	MaxBatch     = 64 << 20
)

var (
	siteID = regexp.MustCompile("^[a-z][a-z0-9-]{0,31}$")
	label  = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
)

type Entry struct {
	Digest string
	Size   int64
	Folder bool
}
type Site struct {
	ID, Version string
	Names       []string
	Enabled     bool
	Changed     int64
	QuotaMiB    int
	DBBytes     int64
	Bytes       int64
	Files       map[string]Entry
}
type Change struct {
	Action, ID                 string
	Names                      []string
	Enabled                    bool
	QuotaMiB                   int
	Path, Destination, Restore string
	Replace                    bool
	Payload                    []byte
}
type Version struct {
	SourceRevision string
	Version        string
	Names          []string
	Enabled        bool
	Changed        int64
	QuotaMiB       int
	Bytes          int64
}

func ValidSiteID(id string) bool {
	return siteID.MatchString(id) && !strings.HasSuffix(id, "-") && id != "ops" && id != "panel"
}

// ValidDomain applies the same IDNA-ASCII and reserved-name policy inside external brokers.
func ValidDomain(s string) bool { return validDomain(s) }
func validDomain(s string) bool {
	if s == "" || len(s) > 253 || net.ParseIP(s) != nil || s == "localhost" || strings.HasSuffix(s, ".localhost") {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 || len(labels[len(labels)-1]) < 2 {
		return false
	}
	for _, x := range labels {
		if !label.MatchString(x) {
			return false
		}
	}
	return strings.ContainsAny(labels[len(labels)-1], "abcdefghijklmnopqrstuvwxyz")
}
func validPath(s string) bool {
	if s == "" || s == "." || len(s) > 240 || !utf8.ValidString(s) || path.Clean(s) != s || strings.HasPrefix(s, "/") || strings.ContainsAny(s, "\\:*?\"<>|") || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) > 16 {
		return false
	}
	for _, name := range parts {
		if len(name) > 100 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.TrimSpace(name) != name {
			return false
		}
		lower := strings.ToLower(name)
		if lower == "web.config" || strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".key") {
			return false
		}
	}
	return true
}
func (s Site) check() error {
	if !ValidSiteID(s.ID) || len(s.Names) < 1 || len(s.Names) > 16 {
		return invalid("请填写网站标识和 1–16 个域名")
	}
	for _, host := range s.Names {
		if !validDomain(host) {
			return invalid("域名格式错误或属于面板保留地址")
		}
	}
	if s.QuotaMiB < 1 || s.QuotaMiB > MaxQuotaMiB || s.DBBytes < 0 || s.DBBytes > MaxQuotaMiB<<20 {
		return invalid("网站总配额须在 1–8192 MiB 之间")
	}
	if s.Files == nil || len(s.Files) > MaxFiles {
		return invalid("目录项目最多 4096 个")
	}
	var used int64
	names := make(map[string]string)
	for filename, file := range s.Files {
		if !validPath(filename) || file.Size < 0 || file.Size > MaxFile {
			return invalid("路径或文件大小不受支持")
		}
		if file.Folder {
			if file.Size != 0 || file.Digest != "" {
				return ErrBad
			}
		} else if !digestPattern.MatchString(file.Digest) {
			return ErrBad
		}
		used += file.Size
		for p := filename; p != "."; p = path.Dir(p) {
			lower := strings.ToLower(p)
			if other := names[lower]; other != "" && other != p {
				return invalid("文件路径大小写冲突")
			}
			names[lower] = p
			if p != filename {
				if parent, exists := s.Files[p]; exists && !parent.Folder {
					return invalid("文件与上级目录重名")
				}
			}
		}
	}
	if used != s.Bytes || used+s.DBBytes > int64(s.QuotaMiB)<<20 {
		return invalid("站点文件和数据库合计超过配额")
	}
	return nil
}
func (st *Store) site(c commit, id string) (Site, error) {
	var site Site
	key, ok := c.Sites[id]
	if !ok {
		return site, ErrMissing
	}
	if st.loadJSON("versions", key, &site) != nil || site.ID != id || site.check() != nil {
		return Site{}, ErrUnsafe
	}
	site.Version = key
	return site, nil
}
func (st *Store) valid(c commit, full bool) error {
	if e := st.shadowGate(c, full); e != nil {
		return e
	}
	if len(c.Sites) > MaxSiteCount {
		return invalid("网站数量已达上限")
	}
	names := make(map[string]bool)
	for id := range c.Sites {
		if _, e := routing(c, id); e != nil {
			return e
		}
		if _, e := jobs(c, id); e != nil {
			return e
		}
		s, e := st.site(c, id)
		if e != nil {
			return e
		}
		for _, n := range s.Names {
			if names[n] {
				return invalid("域名已绑定，请检查其他网站和别名")
			}
			names[n] = true
		}
		if full {
			db, err := st.database(c, s)
			if err != nil {
				return err
			}
			if db != nil {
				db.Close()
			}
			if e = st.verifySite(s); e != nil {
				return e
			}
		}
	}
	return nil
}
func (st *Store) verifySite(s Site) error {
	for _, file := range s.Files {
		if file.Folder {
			continue
		}
		body, err := st.get("objects", file.Digest, MaxFile)
		if err != nil || int64(len(body)) != file.Size {
			return ErrUnsafe
		}
	}
	return nil
}
func (st *Store) saveSite(next *commit, s Site) error {
	return st.saveVersionAt(next, s, time.Now().Unix())
}
func (st *Store) saveVersionAt(next *commit, s Site, at int64) error {
	s.Version = ""
	s.Changed = at
	s.Bytes = 0
	for _, file := range s.Files {
		s.Bytes += file.Size
	}
	if err := s.check(); err != nil {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	key, err := st.keep("versions", raw)
	if err == nil {
		next.Sites[s.ID] = key
		removeStalePolicies(next, s.ID, s.Names)
	}
	return err
}
func (st *Store) History(id string) ([]Version, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.history(id)
}
func (st *Store) history(id string) ([]Version, error) {
	out := []Version{}
	last := ""
	var failure error
	err := st.walk(2500, func(c commit) bool {
		if key := c.Sites[id]; key != "" && key != last {
			s, e := st.site(c, id)
			if e != nil {
				failure = e
				return true
			}
			out = append(out, Version{"", s.Version, s.Names, s.Enabled, s.Changed, s.QuotaMiB, s.Bytes})
			last = key
		}
		return len(out) >= 40
	})
	if combined := errors.Join(err, failure); combined != nil {
		return nil, combined
	}
	keep, e := retention(st.tip)
	if e != nil {
		return nil, e
	}
	if keep.Site == id {
		for _, link := range slices.Backward(keep.History) {
			if link.Version == "" {
				continue
			}
			i := slices.IndexFunc(out, func(v Version) bool { return v.Version == link.Version && v.SourceRevision == "" })
			if i >= 0 {
				out[i].SourceRevision = link.Revision
				continue
			}
			s, e := st.site(commit{Sites: map[string]string{id: link.Version}}, id)
			if e != nil {
				return nil, e
			}
			out = append(out, Version{link.Revision, s.Version, s.Names, s.Enabled, s.Changed, s.QuotaMiB, s.Bytes})
		}
	}
	return out, nil
}
func (st *Store) restore(id, token string) (Site, error) {
	var s Site
	var failure error
	if !digestPattern.MatchString(token) {
		return s, ErrMissing
	}
	if err := st.walk(2500, func(c commit) bool {
		if c.Sites[id] != token {
			return false
		}
		s, failure = st.site(c, id)
		return true
	}); err != nil {
		return s, err
	}
	if failure != nil {
		return s, failure
	}
	if s.ID == "" {
		keep, e := retention(st.tip)
		if e != nil {
			return s, e
		}
		if keep.Site != id || !slices.ContainsFunc(keep.History, func(link mapping) bool { return link.Version == token }) {
			return s, ErrMissing
		}
		s, e = st.site(commit{Sites: map[string]string{id: token}}, id)
		if e != nil {
			return s, e
		}
	}
	return s, st.verifySite(s)
}

// Owner changes and signed client changes enter the same serialized commit path.
func (st *Store) Change(head string, x Change) (string, error) {
	return st.change(head, "owner", x, nil)
}
func (st *Store) change(head, actor string, x Change, guard func(commit) error) (string, error) {
	if !ValidSiteID(x.ID) {
		return "", invalid("标识由小写字母、数字或短横线组成，须以字母开头")
	}
	if len(x.Payload) > MaxBatch {
		return "", invalid("上传过大")
	}
	return st.event(head, actor, x.Action, x.ID, func(c *commit) error {
		if guard != nil {
			if e := guard(*c); e != nil {
				return e
			}
		}
		s, err := st.site(*c, x.ID)
		if err == nil {
			r, e := routing(*c, x.ID)
			if e != nil {
				return e
			}
			if !r.Active.Static() && x.Action != "configure" {
				return invalid("本站由独立服务提供内容，切回静态模式后才能更改本地文件或移除网站")
			}
		}
		switch x.Action {
		case "create":
			if err == nil || c.Settings["removed/"+x.ID] != nil {
				return invalid("标识已使用，请选择新标识")
			}
			if !errors.Is(err, ErrMissing) {
				return err
			}
			s = Site{ID: x.ID, Files: make(map[string]Entry), QuotaMiB: MaxQuotaMiB}
		case "rollback":
			if err != nil && !errors.Is(err, ErrMissing) {
				return err
			}
			old, e := st.restore(x.ID, x.Restore)
			if e != nil {
				return e
			}
			old.DBBytes = s.DBBytes
			if err := st.saveSite(c, old); err != nil {
				return err
			}
			// A restored site is active; any later removal reserves its ID again.
			delete(c.Settings, "removed/"+x.ID)
			return nil
		default:
			if err != nil {
				return err
			}
		}
		pending := make(map[string][]byte)
		switch x.Action {
		case "create", "configure":
			s.Names = slices.Clone(x.Names)
			for i, n := range s.Names {
				s.Names[i] = strings.TrimSpace(strings.ToLower(n))
			}
			s.Enabled = x.Enabled
			if x.QuotaMiB != 0 {
				s.QuotaMiB = x.QuotaMiB
			}
		case "remove":
			if x.Restore != s.ID || s.DBBytes > 0 {
				return invalid("确认标识或先解除数据库归属")
			}
			scheduled, e := jobs(*c, x.ID)
			if e != nil {
				return e
			}
			if scheduled[0].Run != "" || scheduled[1].Run != "" {
				return ErrConflict
			}
			delete(c.Settings, "schedule/"+x.ID)
			delete(c.Settings, "route/"+x.ID)
			delete(c.Sites, x.ID)
			removeStalePolicies(c, x.ID, nil)
			c.Settings["removed/"+x.ID] = json.RawMessage("true")
			return removeBindings(c, x.ID)
		case "publish":
			if !x.Replace && len(s.Files) > 0 {
				return invalid("请确认整站替换")
			}
			contents, err := unpack(x.Payload)
			if err != nil {
				return err
			}
			s.Files = map[string]Entry{}
			for name, data := range contents {
				if data == nil {
					s.Files[name] = Entry{Folder: true}
					continue
				}
				k := digest(data)
				pending[k] = data
				s.Files[name] = Entry{Digest: k, Size: int64(len(data))}
			}
		case "write", "mkdir":
			if !validPath(x.Path) {
				return invalid("路径无效")
			}
			prev, exists := s.Files[x.Path]
			if exists && (!x.Replace || prev.Folder || x.Action == "mkdir") {
				return invalid("同名文件或目录已存在")
			}
			if x.Action == "mkdir" {
				s.Files[x.Path] = Entry{Folder: true}
			} else {
				key := digest(x.Payload)
				pending[key] = x.Payload
				s.Files[x.Path] = Entry{Digest: key, Size: int64(len(x.Payload))}
			}
		case "move", "unlink":
			if !validPath(x.Path) {
				return invalid("路径无效")
			}
			old, ok := s.Files[x.Path]
			if !ok {
				return ErrMissing
			}
			for k := range s.Files {
				if strings.HasPrefix(k, x.Path+"/") {
					return invalid("请先移走目录中的文件")
				}
			}
			if x.Action == "move" {
				if !validPath(x.Destination) {
					return invalid("目标路径无效")
				}
				if _, exists := s.Files[x.Destination]; exists {
					return invalid("目标已存在")
				}
				s.Files[x.Destination] = old
			}
			delete(s.Files, x.Path)
		default:
			return ErrBad
		}
		s.Bytes = 0
		for _, entry := range s.Files {
			s.Bytes += entry.Size
		}
		if e := s.check(); e != nil {
			return e
		}
		for key, b := range pending {
			saved, e := st.keep("objects", b)
			if e != nil {
				return e
			}
			if saved != key {
				return ErrUnsafe
			}
		}
		return st.saveSite(c, s)
	})
}
func (st *Store) Read(id, name string, liveOnly bool) ([]byte, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.stopped {
		return nil, ErrUnsafe
	}
	return st.read(st.tip, id, name, liveOnly)
}
func (st *Store) read(c commit, id, name string, liveOnly bool) ([]byte, error) {
	s, e := st.site(c, id)
	if e != nil {
		return nil, e
	}
	if liveOnly && !s.Enabled {
		return nil, ErrMissing
	}
	file, exists := s.Files[name]
	if !exists || file.Folder {
		return nil, ErrMissing
	}
	return st.get("objects", file.Digest, MaxFile)
}
