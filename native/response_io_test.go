package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBoundedIOReplyWireFormat(t *testing.T) {
	w := httptest.NewRecorder()
	reply(w, http.StatusAccepted, map[string]bool{"ok": true})
	if w.Code != http.StatusAccepted || w.Header().Get("Content-Type") != "application/json; charset=utf-8" || w.Body.String() != "{\"ok\":true}\n" {
		t.Fatalf("response changed: %d %q", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	reply(w, http.StatusOK, func() {})
	if w.Code != http.StatusInternalServerError || w.Body.String() != "{\"error\":\"操作未完成\"}\n" {
		t.Fatalf("encoding failure not contained: %d %q", w.Code, w.Body.String())
	}
}

type deadlineFixtureWriter struct {
	*httptest.ResponseRecorder
	called bool
}

func (w *deadlineFixtureWriter) SetWriteDeadline(time.Time) error {
	w.called = true
	return errors.New("fixture write deadline unavailable")
}

func TestBoundedIODownloadDeadlineFailsBeforeAttachment(t *testing.T) {
	root := t.TempDir()
	release := strings.Repeat("a", 24)
	name := "archive.zip"
	p := filepath.Join(root, "releases", release, name)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	const size = 49 << 20
	if err := os.Truncate(p, size); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	key := strings.Repeat("b", 64)
	a := console{
		sessions: map[string]session{"owner": {until: now.Add(time.Hour), last: now}},
		downloads: map[string]fileTicket{key: {
			Path: name, Release: release, Filename: name, Size: size,
			owner: "owner", host: "panel.example.test", expires: now.Add(time.Minute),
		}},
	}
	r := httptest.NewRequest(http.MethodGet, "https://panel.example.test"+filePrefix+key, nil)
	r.AddCookie(&http.Cookie{Name: cookie, Value: "owner"})

	failing := &deadlineFixtureWriter{ResponseRecorder: httptest.NewRecorder()}
	a.downloadFile(failing, r, root)
	if !failing.called || failing.Code != http.StatusServiceUnavailable || failing.Header().Get("Content-Disposition") != "" {
		t.Fatalf("deadline error reached attachment: %d %v", failing.Code, failing.Header())
	}

	// ResponseRecorder does not implement the optional deadline API. The
	// standard fallback must still serve a normal request and range.
	r.Header.Set("Range", "bytes=0-0")
	fallback := httptest.NewRecorder()
	a.downloadFile(fallback, r, root)
	if fallback.Code != http.StatusPartialContent || len(fallback.Body.Bytes()) != 1 || fallback.Header().Get("Content-Disposition") == "" {
		t.Fatalf("unsupported deadline lost normal range: %d %v", fallback.Code, fallback.Header())
	}
}
