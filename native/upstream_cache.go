package main

import (
	"encoding/json"
	"io"
	"os"
	"sync"
)

const maxUpstreamConfig = 1 << 20

type upstreamConfigCache struct {
	mu    sync.Mutex
	valid os.FileInfo
	ports map[string]int
}

func sameUpstreamFile(a, b os.FileInfo) bool {
	return a != nil && os.SameFile(a, b) && a.ModTime() == b.ModTime() &&
		a.Size() == b.Size() && a.Mode() == b.Mode() && sameUpstreamChangeTime(a, b)
}

func (c *upstreamConfigCache) port(path, name string) int {
	if !handle.MatchString(name) {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	// Open on each lookup to confirm readability. A cache hit skips reading and
	// decoding bytes, but cannot continue serving a withdrawn configuration.
	f, err := openUpstream(path)
	if err != nil {
		c.valid, c.ports = nil, nil
		return 0
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxUpstreamConfig {
		c.valid, c.ports = nil, nil
		return 0
	}
	if sameUpstreamFile(c.valid, fi) {
		return c.ports[name]
	}
	c.valid, c.ports = nil, nil
	b, err := io.ReadAll(io.LimitReader(f, maxUpstreamConfig+1))
	if err != nil || len(b) > maxUpstreamConfig {
		return 0
	}
	after, err := f.Stat()
	if err != nil || !sameUpstreamFile(fi, after) {
		return 0
	}
	var ports map[string]int
	if json.Unmarshal(b, &ports) != nil {
		return 0
	}
	c.valid, c.ports = after, ports
	return ports[name]
}
