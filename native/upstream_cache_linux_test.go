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
