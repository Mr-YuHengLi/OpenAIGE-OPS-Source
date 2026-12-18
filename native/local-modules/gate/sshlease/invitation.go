package sshlease

// InviteProfile is the verifier's pinned PUBLIC trust tuple. It neither
// issues a certificate nor consumes a grant. The owner handler passes its
// digest through a separate user-delivered instruction, not a TLS-only pin.
func (g *Gate) InviteProfile(scope string) (Approval, bool) {
	if g == nil || scope != g.machine || !hex32.MatchString(scope) || g.hostKey == "" || g.caKey == "" || g.hostKey == g.caKey {
		return Approval{}, false
	}
	return Approval{Scope: scope, Host: g.hostKey, CA: g.caKey}, true
}
