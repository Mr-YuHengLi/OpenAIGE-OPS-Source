package platform

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// A terminal can only use one explicitly configured, pinned local account.
// There is no host, command, username or private key in the API.
type Terminal struct {
	User    string
	Port    int
	Private ssh.Signer
	Server  ssh.PublicKey
}

var localUser = regexp.MustCompile("^[a-z_][a-z0-9_-]{0,31}$")
var ErrTerminal = errors.New("本机 SSH 身份或主机公钥未就绪")

func restrictedRead(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, ErrTerminal
	}
	s, e := os.Lstat(path)
	if e != nil || !s.Mode().IsRegular() || s.Size() > 32768 || runtime.GOOS != "windows" && s.Mode().Perm()&0077 != 0 {
		return nil, ErrTerminal
	}
	return os.ReadFile(path)
}
func ReadTerminal(name string) (*Terminal, error) {
	b, e := restrictedRead(name)
	if e != nil {
		return nil, ErrTerminal
	}
	var cfg struct {
		User, Identity, HostKey string
		Port                    int
	}
	if json.Unmarshal(b, &cfg) != nil {
		return nil, ErrTerminal
	}
	pub, _, opts, rest, e := ssh.ParseAuthorizedKey([]byte(cfg.HostKey))
	if e != nil || len(opts) > 0 || len(rest) > 0 || pub.Type() != ssh.KeyAlgoED25519 {
		return nil, ErrTerminal
	}
	key, e := restrictedRead(cfg.Identity)
	if e != nil {
		return nil, ErrTerminal
	}
	signer, e := ssh.ParsePrivateKey(key)
	if e != nil {
		return nil, ErrTerminal
	}
	term := &Terminal{cfg.User, cfg.Port, signer, pub}
	if !term.Valid() {
		return nil, ErrTerminal
	}
	return term, nil
}
func (t *Terminal) Valid() bool {
	return t != nil && t.Port > 0 && t.Port <= 65535 && t.User != "root" && t.User != "administrator" && localUser.MatchString(t.User) && t.Private != nil && t.Server != nil
}

type Session struct {
	session *ssh.Session
	client  *ssh.Client
	Input   io.WriteCloser
}

func (t *Terminal) Start(ctx context.Context, out io.Writer) (*Session, error) {
	if !t.Valid() {
		return nil, ErrTerminal
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(t.Port))
	conn, e := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", addr)
	if e != nil {
		return nil, e
	}
	conn.SetDeadline(time.Now().Add(7 * time.Second))
	cfg := &ssh.ClientConfig{User: t.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(t.Private)}, HostKeyAlgorithms: []string{t.Server.Type()},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if subtle.ConstantTimeCompare(key.Marshal(), t.Server.Marshal()) != 1 {
				return ErrTerminal
			}
			return nil
		}}
	transport, chans, requests, e := ssh.NewClientConn(conn, addr, cfg)
	if e != nil {
		conn.Close()
		return nil, e
	}
	client := ssh.NewClient(transport, chans, requests)
	session, e := client.NewSession()
	if e != nil {
		client.Close()
		return nil, e
	}
	input, e := session.StdinPipe()
	if e != nil {
		client.Close()
		return nil, e
	}
	session.Stdout = out
	session.Stderr = out
	if e = session.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{ssh.ECHO: 1}); e != nil {
		client.Close()
		return nil, e
	}
	if e = session.Shell(); e != nil {
		client.Close()
		return nil, e
	}
	conn.SetDeadline(time.Time{})
	return &Session{session, client, input}, nil
}
func (s *Session) Resize(rows, cols int) error {
	if rows < 4 || cols < 12 || rows > 180 || cols > 420 {
		return ErrTerminal
	}
	return s.session.WindowChange(rows, cols)
}
func (s *Session) Wait() error { return s.session.Wait() }
func (s *Session) Close()      { s.client.Close() }
