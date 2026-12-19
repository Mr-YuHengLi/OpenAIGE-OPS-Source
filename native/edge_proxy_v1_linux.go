//go:build linux

package main

import (
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

const maxProxyV1Header = 107

var errProxyV1 = errors.New("invalid trusted edge peer header")

// readProxyV1Peer is used only after authenticating the dedicated Unix peer
// with SO_PEERCRED and selecting this mode explicitly. The TLS stream is next;
// do not buffer ahead or interpret any HTTP header as peer authority.
func readProxyV1Peer(r io.Reader) (netip.AddrPort, error) {
	var buf [maxProxyV1Header]byte
	for i := range buf {
		if _, err := io.ReadFull(r, buf[i:i+1]); err != nil {
			return netip.AddrPort{}, errProxyV1
		}
		b := buf[i]
		if b == '\n' {
			if i == 0 || buf[i-1] != '\r' {
				return netip.AddrPort{}, errProxyV1
			}
			return parseProxyV1(string(buf[:i-1]))
		}
		if b < ' ' && b != '\r' || b > '~' || i > 0 && buf[i-1] == '\r' {
			return netip.AddrPort{}, errProxyV1
		}
	}
	return netip.AddrPort{}, errProxyV1
}

func parseProxyV1(line string) (netip.AddrPort, error) {
	f := strings.Split(line, " ")
	if len(f) != 6 || f[0] != "PROXY" || (f[1] != "TCP4" && f[1] != "TCP6") {
		return netip.AddrPort{}, errProxyV1
	}
	parse := func(s, port string) (netip.AddrPort, error) {
		addr, e := netip.ParseAddr(s)
		if e != nil || addr.Zone() != "" || addr.Is4() != (f[1] == "TCP4") || addr.IsUnspecified() || addr.IsMulticast() {
			return netip.AddrPort{}, errProxyV1
		}
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 || strconv.FormatUint(n, 10) != port {
			return netip.AddrPort{}, errProxyV1
		}
		return netip.AddrPortFrom(addr.Unmap(), uint16(n)), nil
	}
	source, err := parse(f[2], f[4])
	if err != nil {
		return netip.AddrPort{}, err
	}
	_, err = parse(f[3], f[5])
	return source, err
}

// Existing format uses a 16-byte IPv6-form address, v4-mapped if applicable.
func edgePeerFromOAP1(r io.Reader) (netip.AddrPort, error) {
	var b [22]byte
	if _, e := io.ReadFull(r, b[:]); e != nil || string(b[:4]) != "OAP1" {
		return netip.AddrPort{}, errProxyV1
	}
	var raw [16]byte
	copy(raw[:], b[4:20])
	ip := netip.AddrFrom16(raw).Unmap()
	port := uint16(b[20])<<8 | uint16(b[21])
	if ip.IsUnspecified() || ip.IsMulticast() || port == 0 {
		return netip.AddrPort{}, errProxyV1
	}
	return netip.AddrPortFrom(ip, port), nil
}
