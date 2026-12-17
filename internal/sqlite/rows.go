// Package sqlite runs a small fixed set of typed table operations against a
// private working copy. No SQL or filesystem path is supplied by the user.
package sqlite

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"time"
)

const MaxBytes = 32 << 20

//go:embed rows.py
var worker string

type Column struct{ Name, Type string }
type Command struct {
	Action, Table, Confirm string
	Row                    int64
	Values                 map[string]string
	Columns                []Column
	Offset                 int
}
type Row struct {
	ID     int64
	Values map[string]string
}
type View struct {
	Tables        []string
	Selected      string
	Columns       []Column
	Rows          []Row
	Offset, Total int
}
type Reply struct {
	View
	Error, Runtime string
}

var ErrWorker = errors.New("SQLite 执行器不可用")
var permit = make(chan struct{}, 1)

func run(ctx context.Context, wd string, x Command) (Reply, error) {
	var out Reply
	bin := "/usr/bin/python3"
	env := []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	if runtime.GOOS == "windows" {
		name, e := exec.LookPath("python.exe")
		if e != nil || !filepath.IsAbs(name) {
			return out, ErrWorker
		}
		bin = name
		env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	}
	limited, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	payload, e := json.Marshal(x)
	if e != nil {
		return out, e
	}
	p := exec.CommandContext(limited, bin, "-I", "-B", "-S", "-X", "utf8", "-c", worker)
	p.Dir = wd
	p.Stdin = bytes.NewReader(payload)
	p.Env = env
	b, e := p.Output()
	if e != nil || len(b) > 10<<20 || json.Unmarshal(b, &out) != nil || out.Error == "missing-runtime" {
		return Reply{}, ErrWorker
	}
	return out, nil
}

func Probe(ctx context.Context) (string, error) {
	v, e := run(ctx, "", Command{Action: "probe"})
	if e != nil || v.Runtime == "" {
		return "", ErrWorker
	}
	return v.Runtime, nil
}

// Execute creates a new private workspace, streams one verified image into it,
// and discards the scratch file after the caller commits (or rejects) the result.
func Execute(ctx context.Context, volume *os.Root, x Command, src io.Reader, commit func(*os.File, int64) error) (Reply, error) {
	select {
	case permit <- struct{}{}:
		defer func() { <-permit }()
	case <-ctx.Done():
		return Reply{}, ctx.Err()
	}
	if _, err := Probe(ctx); err != nil {
		return Reply{}, err
	}
	dir := "private/tx-" + rand.Text()
	if e := volume.Mkdir(dir, 0700); e != nil {
		return Reply{}, e
	}
	defer volume.Remove(dir)
	name := dir + "/site.sqlite"
	f, e := volume.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return Reply{}, e
	}
	defer volume.Remove(name)
	var n int64
	if src != nil {
		n, e = io.Copy(f, io.LimitReader(src, MaxBytes+1))
	}
	closeErr := f.Close()
	if e != nil || closeErr != nil || n > MaxBytes {
		return Reply{}, ErrWorker
	}
	wd := filepath.Join(volume.Name(), dir)
	real, e := os.Stat(wd)
	locked, err := volume.Lstat(dir)
	if e != nil || err != nil || !locked.IsDir() || !os.SameFile(real, locked) {
		return Reply{}, ErrWorker
	}
	result, e := run(ctx, wd, x)
	if e != nil || result.Error != "" || x.Action == "read" {
		return result, e
	}
	if commit == nil {
		return Reply{}, ErrWorker
	}
	verified, e := run(ctx, wd, Command{Action: "read", Table: result.Selected, Offset: result.Offset})
	if e != nil || verified.Error != "" || !reflect.DeepEqual(result.View, verified.View) {
		return Reply{}, ErrWorker
	}
	raw, e := volume.Open(name)
	if e != nil {
		return Reply{}, e
	}
	defer raw.Close()
	info, e := raw.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > MaxBytes {
		return Reply{}, ErrWorker
	}
	size := info.Size()
	if len(result.Tables) == 0 {
		if x.Action != "drop" {
			return Reply{}, ErrWorker
		}
		size = 0
	}
	if e = commit(raw, size); e != nil {
		return Reply{}, e
	}
	return result, nil
}
