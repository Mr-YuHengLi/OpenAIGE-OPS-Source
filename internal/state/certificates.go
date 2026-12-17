package state

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"openaige.dev/ops/internal/certificate"
	"slices"
	"strings"
	"sync"
	"time"
)

type Domain struct {
	ID, Name string
}
type Renewal struct {
	Domain
	Auto bool
	Days int
}
type policy struct {
	Renewal
	Bundle   string
	FailedAt int64
}
type Status struct {
	Retained bool
	Renewal
	Fingerprint, Issuer       string
	Expires, DueAt, FailedAt  int64
	Valid, Enabled, Permitted bool
}
type Inventory struct {
	Head                    string
	Configured, CustomTrust bool
	Records                 []Status
}
type Certificates struct {
	Store     *Store
	Authority certificate.Authority
	Now       func() time.Time
	issue     sync.Mutex
}

var ErrIssuer = errors.New("未连接签发执行器")

func (s *Certificates) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}
func (d Domain) id() string { return "cert/" + d.ID + "/" + d.Name }
func readPolicy(c commit, d Domain) (policy, error) {
	p := policy{Renewal: Renewal{Domain: d, Days: 30}}
	raw, ok := c.Settings[d.id()]
	if ok {
		if json.Unmarshal(raw, &p) != nil || p.Domain != d || p.Days < 7 || p.Days > 45 || p.Bundle != "" && !digestPattern.MatchString(p.Bundle) {
			return policy{}, ErrUnsafe
		}
	}
	return p, nil
}
func removeStalePolicies(c *commit, id string, names []string) {
	prefix := "cert/" + id + "/"
	for k := range c.Settings {
		if domain, ok := strings.CutPrefix(k, prefix); ok && !slices.Contains(names, domain) {
			delete(c.Settings, k)
		}
	}
}
func (st *Store) bound(c commit, d Domain) (policy, Site, error) {
	keep, e := retention(c)
	if e != nil {
		return policy{}, Site{}, e
	}
	if keep.bound(d) {
		return policy{}, Site{}, invalid("原证书仍由原系统保管，不能重复申请或续签")
	}
	site, e := st.site(c, d.ID)
	if e != nil {
		return policy{}, Site{}, e
	}
	if !slices.Contains(site.Names, d.Name) {
		return policy{}, Site{}, ErrMissing
	}
	p, e := readPolicy(c, d)
	return p, site, e
}
func (s *Certificates) Set(head string, r Renewal) (string, error) {
	if r.Days < 7 || r.Days > 45 {
		return "", invalid("续签提前量应为 7–45 天")
	}
	return s.Store.event(head, "owner", "ssl.configure", r.ID, func(c *commit) error {
		p, _, e := s.Store.bound(*c, r.Domain)
		if e != nil {
			return e
		}
		p.Renewal = r
		c.Settings[r.id()], e = json.Marshal(p)
		return e
	})
}

func (s *Certificates) describe(p policy, enabled bool) (Status, *tls.Certificate, error) {
	permitted := s.Authority.Sign != nil && (s.Authority.Permitted == nil || s.Authority.Permitted(p.ID, p.Name))
	status := Status{Permitted: permitted, Renewal: p.Renewal, Enabled: enabled, FailedAt: p.FailedAt}
	if p.Bundle == "" {
		return status, nil, nil
	}
	var x certificate.Chain
	b, e := s.Store.get("private", p.Bundle, 256<<10)
	if e != nil || json.Unmarshal(b, &x) != nil || len(x.DER) == 0 {
		return status, nil, ErrUnsafe
	}
	leaf, e := x509.ParseCertificate(x.DER[0])
	if e != nil {
		return status, nil, ErrUnsafe
	}
	status.Fingerprint = certificate.Fingerprint(leaf)
	status.Issuer = leaf.Issuer.CommonName
	status.Expires = leaf.NotAfter.Unix()
	// Do not loop on short-lived certificates: renew no sooner than two thirds of lifetime.
	delay := min(time.Duration(p.Days)*24*time.Hour, leaf.NotAfter.Sub(leaf.NotBefore)/3)
	status.DueAt = leaf.NotAfter.Add(-delay).Unix()
	pair, e := s.Authority.Verify(x, p.Name, s.now())
	status.Valid = e == nil
	return status, pair, nil
}
func (s *Certificates) Inventory() (Inventory, error) {
	st := s.Store
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.stopped {
		return Inventory{}, ErrUnsafe
	}
	out := Inventory{Head: st.head, Configured: s.Authority.Sign != nil, CustomTrust: s.Authority.Roots != nil, Records: []Status{}}
	held, e := retention(st.tip)
	if e != nil {
		return Inventory{}, e
	}
	for id := range st.tip.Sites {
		site, e := st.site(st.tip, id)
		if e != nil {
			return Inventory{}, e
		}
		for _, domain := range site.Names {
			p, e := readPolicy(st.tip, Domain{id, domain})
			if e != nil {
				return Inventory{}, e
			}
			v, _, e := s.describe(p, site.Enabled)
			if e != nil {
				return Inventory{}, e
			}
			for _, cert := range held.Certificates {
				if cert.Name == domain {
					v.Retained = true
					v.Permitted = false
					v.Fingerprint = cert.Fingerprint
					v.Valid = false
					v.Auto = false
				}
			}
			out.Records = append(out.Records, v)
		}
	}
	slices.SortFunc(out.Records, func(a, b Status) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// Resolve always rechecks the current binding and trust at handshake time.
// There is no fallback certificate or cross-site SNI.
func (s *Certificates) Resolve(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	st := s.Store
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.stopped {
		return nil, ErrUnsafe
	}
	host := strings.ToLower(hello.ServerName)
	if !validDomain(host) {
		return nil, ErrMissing
	}
	for id := range st.tip.Sites {
		site, e := st.site(st.tip, id)
		if e != nil {
			return nil, e
		}
		if !site.Enabled || !slices.Contains(site.Names, host) {
			continue
		}
		p, e := readPolicy(st.tip, Domain{id, host})
		if e != nil {
			return nil, e
		}
		status, pair, e := s.describe(p, true)
		if e != nil || !status.Valid {
			return nil, certificate.ErrUnverified
		}
		return pair, nil
	}
	return nil, ErrMissing
}
func (s *Certificates) Issue(ctx context.Context, head string, d Domain, automatic bool) (string, error) {
	if !s.issue.TryLock() {
		return "", ErrConflict
	}
	defer s.issue.Unlock()
	if s.Authority.Sign == nil {
		return "", ErrIssuer
	}
	st := s.Store
	st.mu.RLock()
	before := st.head
	p, site, e := st.bound(st.tip, d)
	suspended := st.stopped
	st.mu.RUnlock()
	if suspended {
		return "", ErrUnsafe
	}
	if before != head {
		return "", ErrConflict
	}
	if e != nil {
		return "", e
	}
	if !site.Enabled {
		return "", invalid("请先启用网站")
	}
	status, _, e := s.describe(p, true)
	if e != nil {
		return "", e
	}
	if !status.Permitted {
		return "", ErrDenied
	}
	actor := "owner"
	now := s.now()
	if automatic {
		actor = "renewal"
		if !status.Auto || status.Valid && status.DueAt > now.Unix() || status.FailedAt > now.Add(-6*time.Hour).Unix() {
			return "", ErrDenied
		}
	}
	timed, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	x, failure := s.Authority.Request(timed, d.ID, d.Name, now)
	action := "ssl.issue"
	if failure != nil {
		action = "ssl.reject"
	}
	next, e := st.event(head, actor, action, d.ID, func(c *commit) error {
		current, active, err := st.bound(*c, d)
		if err != nil || current != p || !active.Enabled {
			return ErrConflict
		}
		if failure != nil {
			current.FailedAt = s.now().Unix()
		} else {
			if _, err = s.Authority.Verify(x, d.Name, s.now()); err != nil {
				return err
			}
			data, err := json.Marshal(x)
			if err != nil {
				return err
			}
			current.Bundle, err = st.keep("private", data)
			if err != nil {
				return err
			}
			current.FailedAt = 0
			after, _, err := s.describe(current, true)
			if err != nil || !after.Valid || after.Fingerprint == status.Fingerprint {
				return ErrUnsafe
			}
		}
		c.Settings[d.id()], err = json.Marshal(current)
		return err
	})
	if e != nil {
		return "", e
	}
	if failure != nil {
		return next, certificate.ErrUnverified
	}
	return next, nil
}

// Sweep does not fetch any URL; the operator must supply a pinned local issuer.
// Per-domain failures retain their last valid certificate and back off for six hours.
func (s *Certificates) Sweep(ctx context.Context) error {
	if s.Authority.Sign == nil {
		return ErrIssuer
	}
	list, e := s.Inventory()
	if e != nil {
		return e
	}
	cursor := list.Head
	var issues []error
	for _, item := range list.Records {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !item.Auto || !item.Enabled || !item.Permitted {
			continue
		}
		result, e := s.Issue(ctx, cursor, item.Domain, true)
		if errors.Is(e, ErrDenied) {
			continue
		}
		if e != nil {
			issues = append(issues, e)
		}
		if result == "" {
			break
		}
		cursor = result
	}
	return errors.Join(issues...)
}

// ReadActive binds the entire request to the certificate actually negotiated on its connection.
func (s *Certificates) ReadActive(host, fingerprint, filename string) (Selected, []byte, error) {
	st := s.Store
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.stopped {
		return Selected{}, nil, ErrUnsafe
	}
	for id := range st.tip.Sites {
		site, e := st.site(st.tip, id)
		if e != nil {
			return Selected{}, nil, e
		}
		if !site.Enabled || !slices.Contains(site.Names, host) {
			continue
		}
		p, e := readPolicy(st.tip, Domain{id, host})
		if e != nil {
			return Selected{}, nil, e
		}
		stat, _, e := s.describe(p, true)
		if e != nil || !stat.Valid || stat.Fingerprint != fingerprint {
			return Selected{}, nil, ErrDenied
		}
		return st.delivery(site, filename)
	}
	return Selected{}, nil, ErrMissing
}
