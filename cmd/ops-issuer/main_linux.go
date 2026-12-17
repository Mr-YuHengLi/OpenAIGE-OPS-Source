//go:build linux

// The optional issuer runs as its own non-root Unix identity. OPS does not
// install it, start it, or register an account. There is no public listener.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"openaige.dev/ops/internal/certificate"
	"openaige.dev/ops/internal/issuer"
	"openaige.dev/ops/internal/platform"
)

var refused = errors.New("private issuer policy or identity unavailable")

func dir(p string, mode os.FileMode) bool {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return false
	}
	real, e := filepath.EvalSymlinks(p)
	if e != nil || real != p {
		return false
	}
	st, e := os.Lstat(p)
	if e != nil || !st.IsDir() || st.Mode().Perm() != mode {
		return false
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(raw.Uid) == os.Geteuid() && int(raw.Gid) == os.Getegid()
}

func private(path string) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, refused
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 32768 {
		return nil, refused
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(raw.Uid) != os.Geteuid() || raw.Nlink != 1 {
		return nil, refused
	}
	data, e := io.ReadAll(io.LimitReader(f, 32769))
	if e != nil || int64(len(data)) != st.Size() {
		return nil, refused
	}
	return data, nil
}

func load(home string) (*issuer.Service, error) {
	if !dir(home, 0700) {
		return nil, refused
	}
	b, e := private(filepath.Join(home, "policy.json"))
	if e != nil {
		return nil, refused
	}
	var policy struct {
		AccountNumber string
		Grants        []certificate.Grant
		Provider      string
		Challenge     string
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&policy) != nil || d.Decode(new(any)) != io.EOF || policy.Provider != "letsencrypt-production" || policy.Challenge != "http-01" {
		return nil, refused
	}
	key, e := private(filepath.Join(home, "account-key.pem"))
	if e != nil {
		return nil, refused
	}
	defer clear(key)
	pemData, rest := pem.Decode(key)
	if pemData == nil || pemData.Type != "PRIVATE KEY" || len(pemData.Headers) != 0 || len(bytes.TrimSpace(rest)) > 0 {
		return nil, refused
	}
	defer clear(pemData.Bytes)
	anyKey, e := x509.ParsePKCS8PrivateKey(pemData.Bytes)
	priv, ok := anyKey.(*ecdsa.PrivateKey)
	if e != nil || !ok {
		return nil, refused
	}
	return issuer.Production(issuer.Account{Key: priv, Number: policy.AccountNumber, Grants: policy.Grants})
}

func run() error {
	home := flag.String("identity", "", "issuer-only directory, 0700")
	ipc := flag.String("ipc", "", "empty dedicated issuer directory, 0750 shared traversal with panel")
	uid := flag.Int("panel-uid", 0, "existing separate panel account UID")
	challenge := flag.Uint("challenge-port", 0, "reserved operator-assigned loopback port (1024–65535)")
	accept := flag.Bool("enable-production-acme", false, "operator authorizes sign requests on the explicitly approved existing account")
	flag.Parse()
	if !*accept || *challenge < 1024 || *challenge > 65535 || flag.NArg() != 0 || os.Geteuid() < 1 || os.Getuid() != os.Geteuid() ||
		os.Getegid() == 0 || *uid < 1 || *uid == os.Geteuid() || !dir(*ipc, 0750) || *home == *ipc {
		return refused
	}
	contents, e := os.ReadDir(*ipc)
	if e != nil || len(contents) != 0 {
		return refused
	}
	svc, e := load(*home)
	if e != nil {
		return refused
	}
	path := filepath.Join(*ipc, "issuer.sock")
	unix.Umask(0077)
	rpc, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return refused
	}
	defer rpc.Close()
	if os.Chmod(path, 0660) != nil {
		return refused
	}
	tcp, e := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *challenge))
	if e != nil {
		return refused
	}
	defer tcp.Close()
	// The launcher waits for READY, starts the panel, then passes that exact PID
	// over a private pipe on stdin. No PID file, wildcard accept, or auto-discovery.
	fmt.Printf("READY %d\n", os.Getpid())
	line, e := bufio.NewReaderSize(os.Stdin, 24).ReadSlice('\n')
	if e != nil {
		return refused
	}
	pid, e := strconv.Atoi(strings.TrimSuffix(string(line), "\n"))
	if e != nil || pid <= 1 || pid == os.Getpid() {
		return refused
	}
	fd, e := unix.PidfdOpen(pid, 0)
	if e != nil {
		return refused
	}
	defer unix.Close(fd)
	alive := func() bool {
		n, e := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
		return e == nil && n == 0
	}
	peer := platform.LocalPeer{Path: path, UID: *uid, PID: pid}
	if !alive() || peer.Check() != nil {
		return refused
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	validation := &http.Server{Handler: svc, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 4 * time.Second, MaxHeaderBytes: 8192}
	defer validation.Close()
	go func() {
		if e := validation.Serve(tcp); !errors.Is(e, http.ErrServerClosed) {
			stop()
		}
	}()
	go func() {
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				rpc.Close()
				return
			case <-t.C:
				if !alive() {
					stop()
				}
			}
		}
	}()
	pending := make(chan struct{}, 4)
	for ctx.Err() == nil {
		conn, e := rpc.AcceptUnix()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return refused
		}
		if !alive() {
			conn.Close()
			return refused
		}
		select {
		case pending <- struct{}{}:
			go func(request net.Conn) { defer func() { <-pending }(); svc.ServeOne(ctx, request, peer) }(conn)
		default:
			conn.Close()
		}
	}
	return nil
}

func main() {
	if run() != nil {
		log.Fatal("issuer unavailable; check separate identity, explicit policy and supervisor")
	}
}
