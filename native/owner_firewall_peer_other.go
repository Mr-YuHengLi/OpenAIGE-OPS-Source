//go:build !linux

package main

import (
	"errors"
	"net"
	"os"
)

func checkFirewallPeerPath(_ string) (os.FileInfo, error) {
	return nil, errors.New("the firewall service requires linux")
}
func checkFirewallPeer(_ net.Conn, _ string, _ os.FileInfo) error {
	return errors.New("the firewall service requires linux")
}
