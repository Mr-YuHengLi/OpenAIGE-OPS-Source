// Package state keeps one immutable object graph per private OPS installation.
// Publishing replaces a single head after writing every object and its audit event.
package state

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"
)

const marker = "Openaige OPS / cleanroom / state 1\n"

var (
	ErrBusy       = errors.New("工作区已被占用")
	ErrConflict   = errors.New("版本已变化，请刷新后重新确认")
	ErrMissing    = errors.New("对象不存在")
	ErrDenied     = errors.New("未获此项授权")
	ErrUnsafe     = errors.New("工作区或版本校验失败，禁止继续修改")
	ErrBad        = errors.New("参数不完整或超出允许范围")
	digestPattern = regexp.MustCompile("^[a-f0-9]{64}$")
)

type Event struct {
	Revision              uint64
	At                    int64
	Actor, Action, Target string
}
type commit struct {
	Event
	Previous string
	Sites    map[string]string
	Settings map[string]json.RawMessage
}
type Store struct {
	archiving sync.Mutex
	mu        sync.RWMutex
	root      *os.Root
	lease     *os.File
	head      string
	tip       commit
	stopped   bool
}
type Snapshot struct {
	Head     string
	Revision uint64
	Sites    []Site
	Serving  map[string]Destination
}

func digest(b []byte) string    { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func nonce() string             { var b [18]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func invalid(text string) error { return fmt.Errorf("%w：%s", ErrBad, text) }

// Fresh roots only. The command cannot adopt a legacy directory, even if empty.
func Init(name string, owner []byte) error {
	if !filepath.IsAbs(name) || len(owner) == 0 {
		return ErrBad
	}
	if err := os.Mkdir(name, 0700); err != nil {
		return err
	}
	r, err := os.OpenRoot(name)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, dir := range []string{"objects", "events", "versions", "private"} {
		if err = r.Mkdir(dir, 0700); err != nil {
			return err
		}
	}
	if err = writeFile(r, "private/owner", owner); err != nil {
		return err
	}
	first := commit{Event: Event{1, time.Now().Unix(), "owner", "initialize", "workspace"}, Sites: make(map[string]string), Settings: make(map[string]json.RawMessage)}
	enc, err := json.Marshal(first)
	if err != nil {
		return err
	}
	if err = writeFile(r, "events/"+digest(enc), enc); err != nil {
		return err
	}
	if err = writeFile(r, "HEAD", []byte(digest(enc))); err != nil {
		return err
	}
	if err = writeFile(r, ".ops-state", []byte(marker)); err != nil {
		return err
	}
	return syncDir(r, ".")
}

func Open(name string) (*Store, error) {
	if !filepath.IsAbs(name) {
		return nil, ErrUnsafe
	}
	fi, e := os.Lstat(name)
	if e != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || !private(fi) {
		return nil, ErrUnsafe
	}
	root, e := os.OpenRoot(name)
	if e != nil {
		return nil, ErrUnsafe
	}
	st := &Store{root: root}
	ok := false
	defer func() {
		if !ok {
			st.Close()
		}
	}()
	for _, dir := range []string{"objects", "events", "versions", "private"} {
		d, err := root.Lstat(dir)
		if err != nil || !d.IsDir() || !private(d) {
			return nil, ErrUnsafe
		}
	}
	b, e := readFile(root, ".ops-state", 128)
	if e != nil || string(b) != marker {
		return nil, ErrUnsafe
	}
	lease, e := root.OpenFile(".lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, ErrUnsafe
	}
	st.lease = lease
	if lock(lease) != nil {
		return nil, ErrBusy
	}
	b, e = readFile(root, "HEAD", 64)
	if e != nil {
		return nil, e
	}
	st.head = string(b)
	if e = st.loadJSON("events", st.head, &st.tip); e != nil || st.tip.Revision == 0 || st.tip.Sites == nil || st.tip.Settings == nil {
		return nil, ErrUnsafe
	}
	if e = st.valid(st.tip, true); e != nil {
		return nil, e
	}
	ok = true
	return st, nil
}
func (st *Store) Close() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.stopped = true
	if st.lease != nil {
		st.lease.Close()
	}
	return st.root.Close()
}
func (st *Store) Volume() string         { return st.root.Name() }
func (st *Store) Owner() ([]byte, error) { return readFile(st.root, "private/owner", 4096) }
func readFile(r *os.Root, name string, limit int64) ([]byte, error) {
	fi, e := r.Lstat(name)
	if e != nil || !fi.Mode().IsRegular() || !private(fi) || fi.Size() > limit {
		return nil, ErrUnsafe
	}
	f, e := r.Open(name)
	if e != nil {
		return nil, ErrUnsafe
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) != fi.Size() {
		return nil, ErrUnsafe
	}
	return b, nil
}
func writeFile(r *os.Root, name string, b []byte) error {
	file, e := r.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = file.Write(b)
	if e == nil {
		e = file.Sync()
	}
	closeError := file.Close()
	if e == nil {
		e = closeError
	}
	if e != nil {
		return e
	}
	return syncDir(r, filepath.Dir(name))
}
func (st *Store) keep(dir string, b []byte) (string, error) {
	key := digest(b)
	name := dir + "/" + key
	if _, err := st.root.Lstat(name); err == nil {
		cached, e := readFile(st.root, name, int64(len(b)))
		if e != nil || !bytes.Equal(cached, b) {
			return "", ErrUnsafe
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", ErrUnsafe
	}
	tmp := dir + "/.incoming-" + nonce()
	if err := writeFile(st.root, tmp, b); err != nil {
		return "", err
	}
	if err := st.root.Rename(tmp, name); err != nil {
		return "", err
	}
	return key, syncDir(st.root, dir)
}
func (st *Store) get(dir, key string, limit int64) ([]byte, error) {
	if !digestPattern.MatchString(key) {
		return nil, ErrUnsafe
	}
	data, e := readFile(st.root, dir+"/"+key, limit)
	if e != nil || digest(data) != key {
		return nil, ErrUnsafe
	}
	return data, nil
}
func (st *Store) loadJSON(dir, key string, v any) error {
	b, e := st.get(dir, key, 16<<20)
	if e != nil {
		return e
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		return ErrUnsafe
	}
	return nil
}
func (st *Store) event(head, actor, action, target string, apply func(*commit) error) (string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.stopped {
		return "", ErrUnsafe
	}
	if head == "" || head != st.head {
		return "", ErrConflict
	}
	before, err := readFile(st.root, "HEAD", 64)
	if err != nil || string(before) != head {
		return "", ErrUnsafe
	}
	next := commit{}
	if err = st.loadJSON("events", st.head, &next); err != nil {
		return "", err
	}
	next.Previous = st.head
	next.Event = Event{st.tip.Revision + 1, time.Now().Unix(), actor, action, target}
	if err = apply(&next); err != nil {
		return "", err
	}
	if err = st.valid(next, false); err != nil {
		return "", err
	}
	b, err := json.Marshal(next)
	if err != nil || len(b) > 16<<20 {
		return "", ErrBad
	}
	key, err := st.keep("events", b)
	if err != nil {
		return "", err
	}
	stage := "head-" + nonce()
	if err = writeFile(st.root, stage, []byte(key)); err != nil {
		return "", err
	}
	if err = st.root.Rename(stage, "HEAD"); err != nil {
		return "", err
	}
	st.tip, st.head = next, key
	if err = syncDir(st.root, "."); err != nil {
		st.stopped = true
		return "", ErrUnsafe
	}
	return key, nil
}
func (st *Store) Snapshot() (Snapshot, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.stopped {
		return Snapshot{}, ErrUnsafe
	}
	out := Snapshot{Head: st.head, Revision: st.tip.Revision, Sites: []Site{}, Serving: map[string]Destination{}}
	for id := range st.tip.Sites {
		v, e := st.site(st.tip, id)
		if e != nil {
			return Snapshot{}, e
		}
		route, e := routing(st.tip, id)
		if e != nil {
			return Snapshot{}, e
		}
		if !route.Active.Static() {
			out.Serving[id] = route.Active
		}
		out.Sites = append(out.Sites, v)
	}
	slices.SortFunc(out.Sites, func(a, b Site) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out, nil
}
func (st *Store) walk(limit int, consume func(commit) bool) error {
	key, rev := st.head, st.tip.Revision
	for n := 0; key != "" && n < limit; n++ {
		var c commit
		if st.loadJSON("events", key, &c) != nil || c.Revision != rev || rev == 0 || (rev == 1) != (c.Previous == "") {
			return ErrUnsafe
		}
		if consume(c) {
			break
		}
		key = c.Previous
		rev--
	}
	return nil
}
func (st *Store) Audit() ([]Event, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	out := []Event{}
	err := st.walk(100, func(c commit) bool { out = append(out, c.Event); return false })
	return out, err
}
