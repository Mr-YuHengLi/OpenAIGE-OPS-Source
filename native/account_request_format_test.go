package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestPasswordRequestFormat(t *testing.T) {
	a := uploadFixtureConsole(false)
	for _, tc := range []struct {
		name, request, want string
	}{
		{"syntax", "{", "改密请求格式无效"},
		{"unknown field", `{"password":"test","confirmation":"test","extra":true}`, "改密请求格式无效"},
		{"trailing object", `{"password":"test","confirmation":"test"}{}`, "改密请求格式无效"},
		{"missing confirmation", `{"password":"test"}`, "改密请求格式无效"},
		{"over account limit", strings.Repeat(" ", 8193), "改密请求过大"},
		{"different confirmation", `{"current":"synthetic-original-password","password":"new-test-password","confirmation":"other-test-password"}`, "两次新密码不一致"},
		{"length", `{"current":"synthetic-original-password","password":"test","confirmation":"test"}`, "请使用至少 12 个字符、最多 1024 字节的新密码"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			a.ServeHTTP(w, uploadFixtureRequest("password", localOwnerCSRF, true, strings.NewReader(tc.request)))
			var got struct{ Error string }
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusBadRequest || got.Error != tc.want {
				t.Errorf("status=%d error=%q decode=%v; want 400 and %q", w.Code, got.Error, err, tc.want)
			}
			if s, ok := a.sessions[localOwnerCookie]; !ok || s.passwordFailures != 0 {
				t.Fatal("format validation should not change the authentication failure count")
			}
		})
	}
}

func TestPasswordCurrentPresence(t *testing.T) {
	a := qaPasswordConsole(t)
	for _, tc := range []struct {
		name, request string
	}{
		{"omitted", `{"password":"synthetic-next-password","confirmation":"synthetic-next-password"}`},
		{"null", `{"current":null,"password":"synthetic-next-password","confirmation":"synthetic-next-password"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			a.ServeHTTP(w, uploadFixtureRequest("password", localOwnerCSRF, true, strings.NewReader(tc.request)))
			var got struct{ Error string }
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusBadRequest || got.Error != "请提供原密码" {
				t.Fatalf("status=%d error=%q decode=%v", w.Code, got.Error, err)
			}
			if s, ok := a.sessions[localOwnerCookie]; !ok || s.passwordFailures != 0 {
				t.Fatal("missing field must not change the existing owner's failure count")
			}
		})
	}
	r := qaPasswordRequest(t, a, "")
	defer r.Body.Close()
	var got struct{ Error string }
	if err := json.NewDecoder(r.Body).Decode(&got); err != nil || r.StatusCode != http.StatusBadRequest || got.Error != "原密码不正确" {
		t.Fatalf("status=%d error=%q decode=%v", r.StatusCode, got.Error, err)
	}
	if s, ok := a.sessions[localOwnerCookie]; !ok || s.passwordFailures != 1 {
		t.Fatal("explicit empty credential must be handled as an unsuccessful verification")
	}
}

func TestFirstPasswordDoesNotRequireCurrent(t *testing.T) {
	for _, tc := range []struct {
		name, request string
	}{
		{"omitted", `{"password":"synthetic-next-password","confirmation":"synthetic-next-password"}`},
		{"null", `{"current":null,"password":"synthetic-next-password","confirmation":"synthetic-next-password"}`},
		{"empty", `{"current":"","password":"synthetic-next-password","confirmation":"synthetic-next-password"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := uploadFixtureConsole(true)
			a.path = filepath.Join(t.TempDir(), "account.json")
			if err := savePassword(a.path, qaOldPassword, true); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			a.ServeHTTP(w, uploadFixtureRequest("password", localOwnerCSRF, true, strings.NewReader(tc.request)))
			if w.Code != http.StatusOK {
				t.Fatalf("first password status=%d body=%q", w.Code, w.Body.String())
			}
			u, err := loadAccount(a.path)
			if err != nil || u.First || !u.matches("synthetic-next-password") {
				t.Fatal("first password was not saved")
			}
		})
	}
}
