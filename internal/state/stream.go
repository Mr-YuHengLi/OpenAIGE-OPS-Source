package state

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

// openBlob verifies a single immutable object before handing out its read-only handle.
func (st *Store) openBlob(dir, hash string, size int64) (*os.File, error) {
	if !digestPattern.MatchString(hash) || size < 0 {
		return nil, ErrUnsafe
	}
	name := dir + "/" + hash
	fi, e := st.root.Lstat(name)
	if e != nil || !fi.Mode().IsRegular() || !private(fi) || fi.Size() != size {
		return nil, ErrUnsafe
	}
	file, e := st.root.Open(name)
	if e != nil {
		return nil, ErrUnsafe
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(file, size+1))
	if e != nil || n != size || hex.EncodeToString(h.Sum(nil)) != hash {
		file.Close()
		return nil, ErrUnsafe
	}
	if _, e = file.Seek(0, io.SeekStart); e != nil {
		file.Close()
		return nil, ErrUnsafe
	}
	return file, nil
}

type stage struct {
	store     *Store
	dir, name string
	file      *os.File
}

func (st *Store) stage(dir string) (*stage, error) {
	name := dir + "/.incoming-" + nonce()
	f, e := st.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return nil, e
	}
	return &stage{store: st, dir: dir, name: name, file: f}, nil
}
func (s *stage) discard() {
	if s.file != nil {
		s.file.Close()
	}
	if s.name != "" {
		s.store.root.Remove(s.name)
	}
}
func (s *stage) fingerprint() (string, int64, error) {
	if _, e := s.file.Seek(0, io.SeekStart); e != nil {
		return "", 0, e
	}
	h := sha256.New()
	n, e := io.Copy(h, s.file)
	return hex.EncodeToString(h.Sum(nil)), n, e
}
func (s *stage) finish(hash string, size int64) error {
	if !digestPattern.MatchString(hash) {
		return ErrUnsafe
	}
	if err := s.file.Sync(); err != nil {
		return err
	}
	if err := s.file.Close(); err != nil {
		return err
	}
	s.file = nil
	name := s.dir + "/" + hash
	st := s.store
	if _, err := st.root.Lstat(name); errors.Is(err, os.ErrNotExist) {
		if err = st.root.Rename(s.name, name); err != nil {
			return err
		}
		s.name = ""
		if err = syncDir(st.root, s.dir); err != nil {
			return err
		}
	} else if err != nil {
		return ErrUnsafe
	}
	verify, e := st.openBlob(s.dir, hash, size)
	if e != nil {
		return e
	}
	return verify.Close()
}
func (st *Store) keepReader(dir string, r io.Reader, size int64) (string, error) {
	tmp, e := st.stage(dir)
	if e != nil {
		return "", e
	}
	defer tmp.discard()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(tmp.file, h), io.LimitReader(r, size+1))
	if e != nil || n != size {
		return "", ErrUnsafe
	}
	hash := hex.EncodeToString(h.Sum(nil))
	return hash, tmp.finish(hash, size)
}
