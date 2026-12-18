//go:build linux

package cloudfirewall

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type FileAudit struct{ Path string }

const auditLimit = 16 << 20

func (f FileAudit) open(write bool) (*os.File, error) {
	const unsafe = 0077
	if !filepath.IsAbs(f.Path) || filepath.Clean(f.Path) != f.Path {
		return nil, ErrAudit
	}
	dir := filepath.Dir(f.Path)
	real, e := filepath.EvalSymlinks(dir)
	if e != nil || real != dir {
		return nil, ErrAudit
	}
	d, e := os.Stat(dir)
	if e != nil || !d.IsDir() || d.Mode().Perm()&unsafe != 0 || d.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, ErrAudit
	}
	var flags int
	if write {
		flags = os.O_CREATE | os.O_WRONLY | os.O_APPEND
	} else {
		flags = os.O_RDONLY
	}
	a, e := os.OpenFile(f.Path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	info, e := a.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Size() >= auditLimit {
		_ = a.Close()
		return nil, ErrAudit
	}
	return a, nil
}
func (f FileAudit) Record(ctx context.Context, v Event) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	a, e := f.open(true)
	if e != nil {
		return e
	}
	defer a.Close()
	if e = syscall.Flock(int(a.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return e
	}
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if _, e = a.Write(append(b, '\n')); e != nil {
		return e
	}
	if e = a.Sync(); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(f.Path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (f FileAudit) Owns(ctx context.Context, group, rule, token string) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	a, e := f.open(false)
	if errors.Is(e, os.ErrNotExist) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	defer a.Close()
	if e = syscall.Flock(int(a.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); e != nil {
		return false, e
	}
	sc := bufio.NewScanner(io.LimitReader(a, auditLimit+1))
	matched := false
	var n int
	for sc.Scan() {
		n += len(sc.Bytes()) + 1
		if n >= auditLimit || ctx.Err() != nil {
			return false, ErrAudit
		}
		var v Event
		if json.Unmarshal(sc.Bytes(), &v) != nil {
			return false, ErrAudit
		}
		if v.Group == group && v.RuleID == rule && v.Phase == "result" && v.State == "confirmed" {
			if v.Operation == "allow" && v.Token == token {
				matched = true
			}
			if v.Operation == "revoke" {
				matched = false
			}
		}
	}
	return matched, sc.Err()
}
