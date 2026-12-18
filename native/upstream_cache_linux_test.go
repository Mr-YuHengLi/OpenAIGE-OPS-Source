package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUpstreamCacheRefreshesAfterSameMtimeRewrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upstreams.json")
	stamp := time.Unix(1690000000, 0)
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	write("{\"sample\":10001}")
	var c upstreamConfigCache
	if got := c.port(path, "sample"); got != 10001 {
		t.Fatalf("initial port = %d", got)
	}
	time.Sleep(2 * time.Millisecond)
	write("{\"sample\":10002}")
	if got := c.port(path, "sample"); got != 10002 {
		t.Fatalf("updated port = %d", got)
	}
}

func TestUpstreamCacheRequiresRegularConfigurationPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "upstreams.json")
	next := filepath.Join(dir, "replacement.json")
	write := func(name string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(`{"sample":10001}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(path)
	var c upstreamConfigCache
	if got := c.port(path, "sample"); got != 10001 {
		t.Fatalf("regular configuration port = %d", got)
	}
	if err := os.Rename(path, next); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(next, path); err != nil {
		t.Fatal(err)
	}
	if got := c.port(path, "sample"); got != 0 {
		t.Fatalf("non-regular configuration returned port %d", got)
	}
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
	if got := c.port(path, "sample"); got != 10001 {
		t.Fatalf("restored regular configuration port = %d", got)
	}
}
