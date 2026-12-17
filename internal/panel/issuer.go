package panel

import (
	"context"
	"encoding/json"
	"io"
	"time"

	"openaige.dev/ops/internal/certificate"
	"openaige.dev/ops/internal/platform"
	"openaige.dev/ops/internal/state"
)

func askIssuer(ctx context.Context, p platform.LocalPeer, command certificate.Command) (certificate.Report, error) {
	var reply certificate.Report
	c, e := p.Connect(ctx)
	if e != nil {
		return reply, e
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	command.Version = certificate.WireVersion
	if e = c.SetDeadline(time.Now().Add(45 * time.Second)); e != nil {
		return reply, e
	}
	if e = json.NewEncoder(c).Encode(command); e != nil {
		return reply, e
	}
	dec := json.NewDecoder(io.LimitReader(c, 200<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&reply) != nil || dec.Decode(new(any)) != io.EOF || reply.Version != certificate.WireVersion {
		return certificate.Report{}, certificate.ErrUnverified
	}
	return reply, nil
}

func (h *Handler) EnableIssuer(p platform.LocalPeer) error {
	if p.PID < 2 || p.UID < 1 || p.Check() != nil {
		return certificate.ErrUnverified
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	info, e := askIssuer(ctx, p, certificate.Command{Action: "inspect"})
	if e != nil || len(info.DER) > 0 || len(info.Allowed) == 0 || len(info.Allowed) > 128 {
		return certificate.ErrUnverified
	}
	permitted := map[string]string{}
	for _, g := range info.Allowed {
		if !state.ValidSiteID(g.Site) || !state.ValidDomain(g.Domain) || permitted[g.Domain] != "" {
			return certificate.ErrUnverified
		}
		permitted[g.Domain] = g.Site
	}
	h.issuer = &p
	h.certs.Authority.Permitted = func(site, name string) bool { return site != "" && permitted[name] == site }
	h.certs.Authority.Sign = func(ctx context.Context, site, name string, csr []byte) ([][]byte, error) {
		if !h.certs.Authority.Permitted(site, name) {
			return nil, certificate.ErrUnverified
		}
		reply, e := askIssuer(ctx, p, certificate.Command{Action: "issue", Grant: certificate.Grant{Site: site, Domain: name}, CSR: csr})
		if e != nil || len(reply.Allowed) != 0 || len(reply.DER) == 0 {
			return nil, certificate.ErrUnverified
		}
		return reply.DER, nil
	}
	return nil
}
