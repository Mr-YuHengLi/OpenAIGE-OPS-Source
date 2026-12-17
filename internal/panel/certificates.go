package panel

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"openaige.dev/ops/internal/certificate"
	"openaige.dev/ops/internal/state"
)

func (h *Handler) RenewCertificates(ctx context.Context) {
	if h.certs.Authority.Sign == nil {
		return
	}
	timer := time.NewTicker(time.Hour)
	defer timer.Stop()
	for {
		if e := h.certs.Sweep(ctx); e != nil && ctx.Err() == nil {
			log.Print("TLS: renewal sweep did not finish cleanly; see owner audit")
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
func (h *Handler) certificateStatus(w http.ResponseWriter, r *http.Request) {
	current, e := h.certs.Inventory()
	// A cached startup authorization is not a health witness. Query the exact
	// pinned peer before showing any issuance action; keep verified leaves and
	// policy controls available even if that peer is down.
	if e == nil && h.issuer != nil {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		report, err := askIssuer(ctx, *h.issuer, certificate.Command{Action: "inspect"})
		current.Configured = err == nil && len(report.DER) == 0 && len(report.Allowed) > 0 && len(report.Allowed) <= 128
		active := map[certificate.Grant]bool{}
		for _, g := range report.Allowed {
			if active[g] || !h.certs.Authority.Permitted(g.Site, g.Domain) {
				current.Configured = false
				break
			}
			active[g] = true
		}
		for i := range current.Records {
			entry := &current.Records[i]
			entry.Permitted = entry.Permitted && current.Configured && active[certificate.Grant{Site: entry.ID, Domain: entry.Name}]
		}
	}
	result(w, current, e)
}
func (h *Handler) certificateEdit(w http.ResponseWriter, r *http.Request) {
	var x struct {
		Action, Confirm string
		state.Renewal
	}
	if !decode(w, r, &x, 4096) {
		return
	}
	head := r.Header.Get("If-Match")
	var key string
	var e error
	switch x.Action {
	case "configure":
		key, e = h.certs.Set(head, x.Renewal)
	case "issue":
		if x.Name == "" || x.Confirm != x.Name {
			problem(w, 422, "请确认要签发的完整域名")
			return
		}
		key, e = h.certs.Issue(r.Context(), head, x.Domain, false)
	default:
		e = state.ErrBad
	}
	if errors.Is(e, state.ErrIssuer) {
		problem(w, 503, "尚未连接签发执行器，未发起申请")
		return
	}
	if errors.Is(e, certificate.ErrUnverified) {
		problem(w, 502, "未取得可验证的证书。请刷新查看记录，原证书未被替换。")
		return
	}
	result(w, map[string]string{"Head": key}, e)
}
