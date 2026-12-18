package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type successfulDeadlineWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *successfulDeadlineWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func TestPanelDownloadExtendedDeadlineThreshold(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int64
		want bool
	}{
		{"exactly eight", 8 << 20, false},
		{"above eight", 8<<20 + 1, true},
		{"medium", 32 << 20, true},
		{"large", 49 << 20, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			release := strings.Repeat("a", 24)
			const name = "fixture.zip"
			p := filepath.Join(base, "releases", release, name)
			if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(p, tc.size); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			key := strings.Repeat("b", 64)
			a := console{
				sessions: map[string]session{"owner": {until: now.Add(time.Hour), last: now}},
				downloads: map[string]fileTicket{key: {
					Path: name, Release: release, Filename: name, Size: tc.size,
					owner: "owner", host: "panel.example.test", expires: now.Add(10 * time.Minute),
				}},
			}
			r := httptest.NewRequest(http.MethodGet, "https://panel.example.test"+filePrefix+key, nil)
			r.AddCookie(&http.Cookie{Name: cookie, Value: "owner"})
			r.Header.Set("Range", "bytes=0-0")
			w := &successfulDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			a.downloadFile(w, r, base)
			if w.Code != http.StatusPartialContent || w.Body.String() != "x" || w.Header().Get("Content-Disposition") == "" {
				t.Fatal("ordinary authorized range changed")
			}
			if tc.want {
				if w.deadline.Before(now.Add(15*time.Minute)) || w.deadline.After(time.Now().Add(15*time.Minute)) {
					t.Fatal("extended deadline did not use the existing 15-minute window")
				}
			} else if !w.deadline.IsZero() {
				t.Fatal("short download altered the standard server deadline")
			}
		})
	}
}
