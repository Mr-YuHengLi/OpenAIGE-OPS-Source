package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
		{"different confirmation", `{"password":"new-test-password","confirmation":"other-test-password"}`, "两次新密码不一致"},
		{"length", `{"password":"test","confirmation":"test"}`, "请使用至少 12 个字符、最多 1024 字节的新密码"},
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
