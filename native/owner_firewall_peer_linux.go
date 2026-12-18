//go:build linux

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

func checkFirewallPeerPath(path string) (os.FileInfo, error) {
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	pi, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || !parent.IsDir() || pi.Uid != 0 || parent.Mode().Perm()&0022 != 0 {
		return nil, errors.New("unsafe firewall socket directory")
	}
	sock, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	si, ok := sock.Sys().(*syscall.Stat_t)
	if !ok || sock.Mode()&os.ModeSocket == 0 || si.Uid != 0 || sock.Mode().Perm() != 0660 {
		return nil, errors.New("unsafe firewall socket")
	}
	return sock, nil
}

func checkFirewallPeer(conn net.Conn, path string, before os.FileInfo) error {
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("not a unix stream")
	}
	link, err := u.SyscallConn()
	if err != nil {
		return err
	}
	var id *syscall.Ucred
	var e error
	err = link.Control(func(fd uintptr) { id, e = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	if err != nil {
		return err
	}
	if e != nil || id == nil || id.Uid != 0 || id.Pid != 1 {
		return errors.New("wrong firewall socket owner")
	}
	live, err := checkFirewallPeerPath(path)
	if err != nil || !os.SameFile(live, before) {
		return errors.New("firewall socket changed")
	}
	return nil
}
