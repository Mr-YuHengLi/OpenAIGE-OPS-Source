package issuer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"time"

	"openaige.dev/ops/internal/certificate"
	"openaige.dev/ops/internal/platform"
)

// A connection carries one bounded JSON line from the already authenticated
// panel process. No request URL, shell command or account material is accepted.
func (s *Service) ServeOne(ctx context.Context, c net.Conn, peer platform.LocalPeer) {
	defer c.Close()
	if !peer.MatchesProcess(c) || c.SetDeadline(time.Now().Add(3*time.Second)) != nil {
		return
	}
	raw, e := bufio.NewReaderSize(c, 8192).ReadSlice('\n')
	if e != nil {
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var command certificate.Command
	if dec.Decode(&command) != nil || dec.Decode(new(any)) != io.EOF || command.Version != certificate.WireVersion {
		return
	}
	result := certificate.Report{Version: certificate.WireVersion}
	if c.SetDeadline(time.Now().Add(43*time.Second)) != nil {
		return
	}
	switch command.Action {
	case "inspect":
		if command.Grant != (certificate.Grant{}) || len(command.CSR) != 0 {
			return
		}
		result.Allowed = s.grants
	case "issue":
		if !s.allow[command.Grant] {
			return
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		// Abort the ACME request if the panel goes away while the challenge
		// is in flight. The peer never writes any more bytes on this stream.
		go func() { var b [1]byte; c.Read(b[:]); cancel() }()
		result.DER, e = s.Order(ctx, command.Grant, command.CSR)
		if e != nil {
			return
		}
	default:
		return
	}
	json.NewEncoder(c).Encode(result)
}
