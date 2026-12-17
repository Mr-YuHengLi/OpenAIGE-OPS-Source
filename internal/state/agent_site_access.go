package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"time"

	"openaige.dev/ops/internal/accesspolicy"
)

const siteAccessSetting = "agent_site_access_v1"

type siteAccessRecord struct {
	RegistryGeneration string
	Approval           accesspolicy.Approval
}
type SiteAccessEdit struct {
	Identity                 accesspolicy.Identity
	RegistryGeneration       string
	Site, ExpectedGeneration string
	Permissions              accesspolicy.Permissions
	ExpiresAt                int64
	Persistent, Revoke       bool
}

func siteAccessRecords(c commit) (map[string]siteAccessRecord, error) {
	out := map[string]siteAccessRecord{}
	if raw, ok := c.Settings[siteAccessSetting]; ok {
		if json.Unmarshal(raw, &out) != nil || out == nil || len(out) > 256 {
			return nil, ErrUnsafe
		}
	}
	for key, r := range out {
		if !r.Approval.Valid() || r.Approval.Target.Kind != "site" || r.RegistryGeneration == "" ||
			key != r.Approval.Identity.Fingerprint+"/"+r.Approval.Target.ID {
			return nil, ErrUnsafe
		}
	}
	return out, nil
}
func siteCeiling(c commit, id, registryGen, site string) (Grant, error) {
	agent, e := requireClient(c, id, registryGen)
	if e != nil {
		return Grant{}, e
	}
	grant, ok := agent.Sites[site]
	if _, exists := c.Sites[site]; !ok || !exists || !grant.Read {
		return Grant{}, ErrDenied
	}
	return grant, nil
}

// EditSiteAccess is only for an authenticated owner handler. The handler
// supplies the verified present pairing and the owner-confirmed scope, and
// does not accept an operating system path from either owner or agent.
func (st *Store) EditSiteAccess(head string, x SiteAccessEdit) (string, error) {
	if !ValidSiteID(x.Site) || !digestPattern.MatchString(x.Identity.Fingerprint) {
		return "", ErrBad
	}
	key := x.Identity.Fingerprint + "/" + x.Site
	action := "client.site-access.approve"
	if x.Revoke {
		action = "client.site-access.revoke"
	}
	return st.event(head, "owner", action, key, func(c *commit) error {
		ceiling, e := siteCeiling(*c, x.Identity.Fingerprint, x.RegistryGeneration, x.Site)
		if e != nil {
			return e
		}
		all, e := siteAccessRecords(*c)
		if e != nil {
			return e
		}
		old, exists := all[key]
		if (!exists && x.ExpectedGeneration != "") || (exists && x.ExpectedGeneration != old.Approval.Generation) {
			return ErrConflict
		}
		now := time.Now().Unix()
		if x.Revoke {
			if !exists || old.Approval.Identity != x.Identity || old.Approval.RevokedAt != 0 || now < old.Approval.GrantedAt {
				return ErrConflict
			}
			old.Approval.RevokedAt = now
			all[key] = old
		} else {
			if x.Permissions.Write && !ceiling.Write || !exists && len(all) >= 256 {
				return ErrDenied
			}
			var gen [32]byte
			if _, e = rand.Read(gen[:]); e != nil {
				return e
			}
			a := accesspolicy.Approval{Identity: x.Identity, Target: accesspolicy.Target{Kind: "site", ID: x.Site},
				Permissions: x.Permissions, Generation: hex.EncodeToString(gen[:]),
				GrantedAt: now, ExpiresAt: x.ExpiresAt, Persistent: x.Persistent}
			if !a.Valid() {
				return ErrBad
			}
			all[key] = siteAccessRecord{RegistryGeneration: x.RegistryGeneration, Approval: a}
		}
		c.Settings[siteAccessSetting], e = json.Marshal(all)
		return e
	})
}

// WithSiteAccess executes a bounded, nonblocking admission callback while the
// registry revision remains current. The callback registers the child session
// for cancellation; it must not call Store methods or start/block on SSH.
// Persist revoke first, then drain the registered session outside the lock.
func (st *Store) WithSiteAccess(id accesspolicy.Identity, site string, action accesspolicy.Action, admit func(accesspolicy.Approval) error) error {
	if admit == nil {
		return ErrBad
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.stopped {
		return ErrUnsafe
	}
	all, e := siteAccessRecords(st.tip)
	if e != nil {
		return e
	}
	r, ok := all[id.Fingerprint+"/"+site]
	if !ok {
		return ErrDenied
	}
	ceiling, e := siteCeiling(st.tip, id.Fingerprint, r.RegistryGeneration, site)
	if e != nil || (action == accesspolicy.Write || action == accesspolicy.SSH) && !ceiling.Write {
		return ErrDenied
	}
	if e = r.Approval.Authorize(time.Now(), id, accesspolicy.Target{Kind: "site", ID: site}, action); e != nil {
		return ErrDenied
	}
	return admit(r.Approval)
}
