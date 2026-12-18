//go:build linux

package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// initNativeOwner intentionally accepts neither a path nor a password argv.
// Its caller must drop privileges to the dedicated panel account first.
func initNativeOwner(in io.Reader) (result error) {
	if os.Getuid() == 0 || os.Getuid() != os.Geteuid() {
		return errors.New("init-owner requires the dedicated unprivileged panel account")
	}
	dir := filepath.Dir(loginPath)
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil || canonical != dir {
		return errors.New("expected a fixed, real account directory")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	parent, err := root.Open(".")
	if err != nil {
		return err
	}
	defer parent.Close()
	fi, err := parent.Stat()
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || fi.Mode().Perm() != 0700 || st.Uid != uint32(os.Geteuid()) {
		return errors.New("account directory must be private and owned by the panel account")
	}
	// Avoid ever consuming a password on repeat initialization.
	if _, err := root.Lstat("account.json"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("account already exists or cannot be checked")
	}
	raw, err := bufio.NewReader(io.LimitReader(in, 1026)).ReadString('\n')
	if err != nil {
		return errors.New("provide one password line on stdin")
	}
	password := strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
	if len(password) < 16 || len(password) > 1024 || !utf8.ValidString(password) || strings.ContainsAny(password, "\x00\r\n") {
		return errors.New("password must be 16–1024 UTF-8 bytes, one line")
	}
	salt := make([]byte, 24)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	digest, err := passwordHash(password, salt)
	if err != nil {
		return err
	}
	tmp := ".init-" + newToken()
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	wrapped := account{User: "open", Salt: hex.EncodeToString(salt), Digest: digest, First: true}
	err = json.NewEncoder(f).Encode(wrapped)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	// Atomic no-replace rename leaves neither a partial account nor a
	// second hard link if the process dies between commit and cleanup.
	dirfd := int(parent.Fd())
	if err = unix.Renameat2(dirfd, tmp, dirfd, "account.json", unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return parent.Sync()
}
