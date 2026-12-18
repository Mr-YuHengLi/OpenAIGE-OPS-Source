package main

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

const loginPath = "/var/lib/oa-login/account.json"
const rounds = 600000
const maxPasswordChangeFailures = 5

type account struct {
	User   string
	Salt   string
	Digest string
	First  bool
}

func loadAccount(path string) (account, error) {
	var u account
	fi, e := os.Lstat(path)
	if e != nil {
		return u, e
	}
	if !fi.Mode().IsRegular() || (runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0) || fi.Size() > 1024 {
		return u, errors.New("unsafe account file")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return u, e
	}
	if json.Unmarshal(b, &u) != nil || u.User != "open" || len(u.Salt) != 48 || len(u.Digest) != 64 {
		return u, errors.New("account state invalid")
	}
	return u, nil
}
func passwordHash(password string, salt []byte) (string, error) {
	b, e := pbkdf2.Key(sha256.New, password, salt, rounds, 32)
	return hex.EncodeToString(b), e
}
func (u account) matches(password string) bool {
	if len(password) == 0 || len(password) > 1024 {
		return false
	}
	salt, e := hex.DecodeString(u.Salt)
	if e != nil {
		return false
	}
	got, e := passwordHash(password, salt)
	return e == nil && same(got, u.Digest)
}
func savePassword(path, password string, first bool) error {
	salt := make([]byte, 24)
	if _, e := rand.Read(salt); e != nil {
		return e
	}
	digest, e := passwordHash(password, salt)
	if e != nil {
		return e
	}
	dir := filepath.Dir(path)
	tmp, e := os.CreateTemp(dir, ".account-")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if e = json.NewEncoder(tmp).Encode(account{"open", hex.EncodeToString(salt), digest, first}); e != nil {
		return e
	}
	if e = tmp.Sync(); e != nil {
		return e
	}
	if e = tmp.Close(); e != nil {
		return e
	}
	if e = os.Rename(tmp.Name(), path); e != nil {
		return e
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (a *console) changePassword(id string, s session, body []byte) string {
	if len(body) > 8192 {
		return "改密请求过大"
	}
	var in *struct {
		Current      *string
		Password     *string
		Confirmation *string
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if !utf8.Valid(body) || dec.Decode(&in) != nil || in == nil ||
		in.Password == nil || in.Confirmation == nil || dec.Decode(new(any)) != io.EOF {
		return "改密请求格式无效"
	}
	if !s.first && in.Current == nil {
		return "请提供原密码"
	}
	password := *in.Password
	if password != *in.Confirmation {
		return "两次新密码不一致"
	}
	// Check length without surrounding spaces; preserve the actual password unchanged.
	if utf8.RuneCountInString(strings.TrimSpace(password)) < 12 || len(password) > 1024 {
		return "请使用至少 12 个字符、最多 1024 字节的新密码"
	}
	u, e := loadAccount(a.path)
	if e != nil || s.first != u.First {
		return "账号状态已变化，请重新登录"
	}
	a.mu.Unlock()
	verified := s.first || u.matches(*in.Current)
	reused := verified && u.matches(password)
	a.mu.Lock()
	live, ok := a.sessions[id]
	current, err := loadAccount(a.path)
	if err != nil || current != u || !ok || s.csrf != live.csrf || !time.Now().Before(live.until) {
		return "账号或会话已变更"
	}
	if !verified {
		live.passwordFailures++
		if live.passwordFailures >= maxPasswordChangeFailures {
			delete(a.sessions, id)
			return "原密码错误次数过多，请重新登录"
		}
		a.sessions[id] = live
		return "原密码不正确"
	}
	// Showing that the supplied current password is valid ends the failure streak.
	live.passwordFailures = 0
	a.sessions[id] = live
	if reused {
		return "新密码与原密码相同"
	}
	if e = savePassword(a.path, password, false); e != nil {
		return "密码状态写入失败，请通过 SSH 检查"
	}
	clear(a.sessions)
	a.code = ""
	a.failures = 0
	return ""
}
