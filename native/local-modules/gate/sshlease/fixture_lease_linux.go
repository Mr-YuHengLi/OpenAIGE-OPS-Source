//go:build linux && oa_cloud_fixture

package sshlease

import (
	"crypto/rand"
	"encoding/hex"
	"sync/atomic"
	"time"
)

// FixtureSingleLease is compiled only into native.test. It binds the isolated
// pre-approved actor that the test launcher already staged. In the product the
// broker always uses a CSPRNG-generated reference via NewLocal.
func FixtureSingleLease(scope string, host, ca []byte, supervisor Supervisor, stamp Stamp, fixtureRef string) (*Gate, error) {
	if !hex32.MatchString(fixtureRef) {
		return nil, bad
	}
	v, e := newCertificateVerifier(scope, host, ca, time.Now)
	if e != nil {
		return nil, e
	}
	var count atomic.Int32
	return newGate(scope, v.hostPin, supervisor, stamp, time.Now, func() string {
		switch count.Add(1) {
		case 1:
			var r [16]byte
			if _, e := rand.Read(r[:]); e != nil {
				return ""
			}
			return hex.EncodeToString(r[:])
		case 2:
			return fixtureRef
		default:
			return ""
		}
	}, v.verify)
}
