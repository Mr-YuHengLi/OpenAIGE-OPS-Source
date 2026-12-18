package cloudfirewall

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// Guard must assert the original owner session, expiry/revocation, exact OPS
// authority and same-origin CSRF for POST. It returns a session-specific stable
// owner binding (never an actual bearer credential).
type Guard func(*http.Request) (ownerSessionBinding string, ok bool)

func Handler(s *Service, guard Guard) http.Handler {
	const base = "/api/ops-cloud-firewall"
	respond := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	decode := func(w http.ResponseWriter, r *http.Request, dst any) bool {
		if r.Header.Get("Content-Type") != "application/json" {
			return false
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		dec.DisallowUnknownFields()
		return dec.Decode(dst) == nil && dec.Decode(new(any)) == io.EOF
	}
	unavailable := func(w http.ResponseWriter, e error, out Result) {
		code, status := "cloud_unavailable", http.StatusBadGateway
		switch {
		case errors.Is(e, ErrScope):
			code, status = "cloud_scope_not_verified", http.StatusForbidden
		case errors.Is(e, ErrStale):
			code, status = "review_again", http.StatusConflict
		case errors.Is(e, ErrUnchanged):
			code, status = "rule_already_exists", http.StatusConflict
		case errors.Is(e, ErrPreview):
			code, status = "invalid_or_expired_preview", http.StatusConflict
		case errors.Is(e, ErrRule):
			code, status = "rule_not_supported", http.StatusBadRequest
		case errors.Is(e, ErrAudit):
			code, status = "audit_unavailable", http.StatusServiceUnavailable
		case errors.Is(e, ErrUnknown):
			code, status = "cloud_outcome_not_verified_refresh", http.StatusConflict
		}
		respond(w, status, struct {
			Code    string
			Outcome Result
		}{code, out})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || guard == nil || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.IsAbs() || r.URL.Opaque != "" ||
			!slicesPath(r.URL.Path, base) {
			http.NotFound(w, r)
			return
		}
		own, ok := guard(r)
		if !ok || own == "" {
			respond(w, http.StatusUnauthorized, map[string]string{"Code": "owner_required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		switch {
		case r.URL.Path == base && r.Method == http.MethodGet:
			inv, e := s.Read(ctx)
			if e != nil {
				unavailable(w, e, Result{})
				return
			}
			// A setting is not an attested capability. The state describes the
			// just-read inventory; each prepare/apply still checks again.
			connection, writable := "read_only", ""
			if _, e := s.writableInventory(inv, s.cfg.WriteGroup); e == nil {
				connection, writable = "editable", s.cfg.WriteGroup
			}
			respond(w, 200, struct {
				Inventory
				Connection    string
				WritableGroup string
			}{inv, connection, writable})
		case r.URL.Path == base+"/preview" && r.Method == http.MethodPost:
			var req Mutation
			if !decode(w, r, &req) {
				unavailable(w, ErrRule, Result{})
				return
			}
			p, e := s.Preview(ctx, own, req)
			if e != nil {
				unavailable(w, e, Result{})
				return
			}
			respond(w, 200, p)
		case r.URL.Path == base+"/apply" && r.Method == http.MethodPost:
			var req struct{ Token string }
			if !decode(w, r, &req) || len(req.Token) != 32 {
				unavailable(w, ErrPreview, Result{})
				return
			}
			out, e := s.applyChecked(ctx, own, req.Token, func() bool { current, ok := guard(r); return ok && current == own })
			if e != nil {
				unavailable(w, e, out)
				return
			}
			respond(w, 200, out)
		default:
			respond(w, http.StatusMethodNotAllowed, map[string]string{"Code": "method_not_allowed"})
		}
	})
}
func slicesPath(p, base string) bool {
	switch strings.TrimPrefix(p, base) {
	case "", "/preview", "/apply":
		return strings.HasPrefix(p, base)
	}
	return false
}
