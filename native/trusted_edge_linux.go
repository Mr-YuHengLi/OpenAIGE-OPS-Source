//go:build linux

package main

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

func edgeListener(l net.Listener) (net.Listener, bool) {
	raw := os.Getenv("OA_EDGE_EXPECTED_UID")
	protocol := os.Getenv("OA_EDGE_PEER_PROTOCOL")
	if protocol != "" && protocol != "haproxy-v1" {
		return nil, false
	}
	if tcp, ok := l.Addr().(*net.TCPAddr); ok {
		return l, raw == "" && protocol == "" && tcp.Port == 443
	}
	u, ok := l.(*net.UnixListener)
	if !ok || u.Addr().Network() != "unix" || u.Addr().String() != "/run/oa-admin-edge/ops-admin.sock" {
		return nil, false
	}
	uid, e := strconv.ParseUint(raw, 10, 32)
	// Never trust root when supplied instead of the dedicated edge identity.
	if e != nil || uid == 0 || uint32(uid) == uint32(os.Geteuid()) {
		return nil, false
	}
	return BackendListener{UnixListener: u, EdgeUID: uint32(uid), HAProxyV1: protocol == "haproxy-v1"}, true
}

func uidOf(c *net.UnixConn, want uint32) bool {
	raw, e := c.SyscallConn()
	if e != nil {
		return false
	}
	good := false
	e = raw.Control(func(fd uintptr) {
		u, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		good = e == nil && u != nil && u.Uid == want && u.Pid > 0
	})
	return e == nil && good
}

type publicPeer struct {
	net.Conn
	remote netip.AddrPort
}

func (p *publicPeer) RemoteAddr() net.Addr { return routedPeer(p.remote) }

type routedPeer netip.AddrPort

func (r routedPeer) String() string  { return netip.AddrPort(r).String() }
func (r routedPeer) Network() string { return "tcp" }

type BackendListener struct {
	*net.UnixListener
	// Fixed service identity, not an HTTP/header configuration.
	EdgeUID   uint32
	HAProxyV1 bool
}

// Accept pins the kernel UID before consuming a fixed-size binary peer claim.
// TLS is subsequently negotiated normally on the connection; the caller owns
// the existing application direct marker only for this listener, not rescue.
func (l BackendListener) Accept() (net.Conn, error) {
	for {
		u, e := l.AcceptUnix()
		if e != nil {
			return nil, e
		}
		if l.EdgeUID == 0 || !uidOf(u, l.EdgeUID) {
			u.Close()
			continue
		}
		_ = u.SetReadDeadline(time.Now().Add(2 * time.Second))
		var peer netip.AddrPort
		if l.HAProxyV1 {
			peer, e = readProxyV1Peer(u)
		} else {
			peer, e = edgePeerFromOAP1(u)
		}
		if e != nil {
			u.Close()
			continue
		}
		_ = u.SetReadDeadline(time.Time{})
		return &publicPeer{u, peer}, nil
	}
}
