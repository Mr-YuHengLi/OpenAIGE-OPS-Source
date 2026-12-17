package state

import "testing"

func TestReservedLoopbackDomains(t *testing.T) {
	for _, host := range []string{"localhost", "site.localhost", "ops-123.admin.localhost", "127.0.0.1", "::1"} {
		if ValidDomain(host) {
			t.Errorf("reserved name accepted: %s", host)
		}
	}
	for _, host := range []string{"example.com", "ops.example.com", "notlocalhost.example.com"} {
		if !ValidDomain(host) {
			t.Errorf("valid hostname refused: %s", host)
		}
	}
}
