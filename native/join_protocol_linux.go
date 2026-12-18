package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
)

const accessOwnerRoute = "/api/agent-access"
const accessSuffix = "/agent-access"
const joinClaimSeconds = 120
const joinSessionCap = 90

var accessOfferPattern = regexp.MustCompile("^([a-f0-9]{16})[.]([a-f0-9]{32})[.]([a-f0-9]{64})$")
var accessHexKey = regexp.MustCompile("^[a-f0-9]{64}$")
var accessHexNonce = regexp.MustCompile("^[a-f0-9]{32}$")
var accessSig = regexp.MustCompile("^[a-f0-9]{128}$")

// There is no bearer credential in an owner-delivered invitation.
// Its commitment pins the original root-controlled public host key AND CA
// before the client processes a challenge from the machine API.
func joinDigest(origin, slot, id, scope, host, ca string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{"Openaige/1.6.0/interactive/1", origin, slot, id, scope, host, ca}, "\n")))
	return hex.EncodeToString(h[:])
}

type accessFrame struct {
	Op, ID, Key, Pin, Nonce, Signature string
	At                                 int64
}

func (m accessFrame) bytes(origin, slot string) []byte {
	return []byte(strings.Join([]string{"Openaige/1.6.0/proof/1", origin + "/machine/v1/" + slot + accessSuffix, m.Op, m.ID, m.Key, m.Pin, m.Nonce, strconv.FormatInt(m.At, 10)}, "\n"))
}
func (m accessFrame) valid(origin, slot string, now int64) bool {
	if (m.Op != "prepare" && m.Op != "offer" && m.Op != "watch") || !accessHexNonce.MatchString(m.ID) || !accessHexNonce.MatchString(m.Nonce) || !accessHexKey.MatchString(m.Pin) || !accessHexKey.MatchString(m.Key) || !accessSig.MatchString(m.Signature) || m.At < now-30 || m.At > now+30 {
		return false
	}
	key, _ := hex.DecodeString(m.Key)
	sig, _ := hex.DecodeString(m.Signature)
	return ed25519.Verify(key, m.bytes(origin, slot), sig)
}

type accessReply struct {
	ID, Nonce, State, Fingerprint, Epoch string
	Scope, Host, CA                      string
	Until                                int64
}
