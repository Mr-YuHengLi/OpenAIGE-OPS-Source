package main

// Durable owner control. Both Go admission and the Linux worker fail closed.
import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

type staticEnablement struct {
	Enabled    bool
	Generation string
}
type staticOwnerSettings struct {
	path string
	mu   sync.Mutex
}

func staticControls(dir string) *staticOwnerSettings {
	return &staticOwnerSettings{path: filepath.Join(dir, "static-controls.json")}
}

func (s *staticOwnerSettings) current() staticEnablement {
	v, e := s.readLocked()
	if e != nil {
		return staticEnablement{}
	}
	return v
}

func (s *staticOwnerSettings) readLocked() (staticEnablement, error) {
	var v staticEnablement
	st, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return v, nil
	}
	if err != nil || !st.Mode().IsRegular() || !validStaticOwnerFile(st) || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) || st.Size() > 400 {
		return v, os.ErrInvalid
	}
	f, err := os.OpenInRoot(filepath.Dir(s.path), filepath.Base(s.path))
	if err != nil {
		return v, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(st, actual) {
		return v, os.ErrInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, 401))
	if err != nil || len(b) > 400 {
		return v, os.ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || !installerDigest.MatchString(v.Generation) {
		return staticEnablement{}, os.ErrInvalid
	}
	return v, nil
}

// Caller authorizes the owner HTTP session, exact Origin and CSRF before calling.
// The lane is held through persistent switch, avoiding admission vs. drain TOCTOU.
func (s *staticOwnerSettings) update(want bool, previous, confirmation string, lane chan struct{}) (staticEnablement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.readLocked()
	if err != nil {
		return staticEnablement{}, err
	}
	if previous != v.Generation || confirmation != staticConfirmation(want) {
		return v, os.ErrPermission
	}
	if v.Enabled == want {
		return v, nil
	}
	if lane == nil {
		return v, os.ErrInvalid
	}
	select {
	case lane <- struct{}{}:
		defer func() { <-lane }()
	default:
		return v, errors.New("site task running; no setting changed")
	}
	unlock, err := fileWriteGrantLock(s.path)
	if err != nil {
		return v, err
	}
	defer unlock()
	// A second panel process could have updated while we waited.
	actual, err := s.readLocked()
	if err != nil || actual != v {
		return staticEnablement{}, os.ErrPermission
	}
	next := staticEnablement{Enabled: want, Generation: newToken()}
	dir := filepath.Dir(s.path)
	f, err := os.CreateTemp(dir, ".static-controls-")
	if err != nil {
		return v, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = json.NewEncoder(f).Encode(next); err != nil {
		return v, err
	}
	if err = f.Sync(); err != nil {
		return v, err
	}
	if err = f.Close(); err != nil {
		return v, err
	}
	if err = os.Rename(f.Name(), s.path); err != nil {
		return v, err
	}
	if err = syncStaticOwnerDirectory(dir); err != nil {
		return staticEnablement{}, err
	}
	return next, nil
}

func staticConfirmation(want bool) string {
	if want {
		return "启用单站静态文件操作"
	}
	return "停用并收回单站静态文件操作"
}

// Unchanged old grants have no generation. They remain denied even after opt-in.
// An owner must separately issue a site-scoped grant against this new generation.
func staticGrantAllowed(v staticEnablement, issuedGeneration string) bool {
	return v.Enabled && installerDigest.MatchString(v.Generation) && same(v.Generation, issuedGeneration)
}

func (s *staticOwnerSettings) serveOwner(w http.ResponseWriter, data []byte) {
	var q struct{ Action, Previous, Confirm string }
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if len(data) > 512 || d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF {
		fail(w, 400, "invalid settings request")
		return
	}
	if q.Action == "status" && q.Previous == "" && q.Confirm == "" {
		s.mu.Lock()
		v, e := s.readLocked()
		s.mu.Unlock()
		if e != nil {
			fail(w, 503, "static setting unavailable")
			return
		}
		reply(w, 200, v)
		return
	}
	if q.Action != "enable" && q.Action != "disable" {
		fail(w, 400, "unknown settings action")
		return
	}
	v, e := s.update(q.Action == "enable", q.Previous, q.Confirm, operationLane)
	if e != nil {
		fail(w, 409, "switch state not confirmed; refresh status (check confirmation, revision, or active work)")
		return
	}
	log.Printf("static controls configured enabled=%t", v.Enabled)
	reply(w, 200, v)
}
