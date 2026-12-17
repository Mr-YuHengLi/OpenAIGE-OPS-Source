//go:build !linux

package platform

import "net"

func (p LocalPeer) verify(c net.Conn) bool { return false }
