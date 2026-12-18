package cloudfirewall

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ErrScope = errors.New("cloud security group write scope cannot be verified")
var ErrStale = errors.New("cloud state changed; review a new preview")
var ErrPreview = errors.New("invalid or expired confirmation")
var ErrRule = errors.New("unsupported rule")
var ErrAudit = errors.New("cloud operation audit unavailable")
var ErrUnknown = errors.New("cloud outcome not verified; refresh before any further action")
var ErrUnchanged = errors.New("an equivalent rule already exists; no cloud change needed")
var regionID = regexp.MustCompile("^[a-z]{2,8}-[a-z0-9]+(?:-[a-z0-9]+)*$")
var groupID = regexp.MustCompile("^sg-[a-z0-9]{6,64}$")
var ruleID = regexp.MustCompile("^sgr-[a-z0-9]{6,64}$")
var instanceID = regexp.MustCompile("^i-[a-z0-9]{6,64}$")
var vpcID = regexp.MustCompile("^vpc-[a-z0-9]{6,64}$")
var eniID = regexp.MustCompile("^eni-[a-z0-9]{6,64}$")
var managed = regexp.MustCompile("^Openaige OPS [0-9a-f]{32}$")

type Config struct {
	Region, Instance, WriteGroup string
	// ApprovedWriteBinding MUST be populated ONLY by the installation operator after
	// verifying that actual cloud credentials cannot change unrelated resources.
	// Never expose it via a request header, HTML form, or an MCP option.
	ApprovedWriteBinding       bool
	TrustedMembershipInventory bool
	ProtectedPorts             []uint16
}
type Rule struct {
	ID, Direction, Protocol, Policy, SourceCIDR, IPv6SourceCIDR, Range, Priority, NIC, Description string
	// Fingerprint of the entire provider rule; detects changes to fields not projected.
	Evidence string
	// Specialty rules must never match a plain CIDR policy or become panel-managed.
	Specialty bool
}
type Group struct {
	ID, Region, VPC, Name string
	Rules                 []Rule
	// A full final provider page without a token is display-only.
	RulesPossiblyTruncated bool `json:",omitempty"`
	// Member instances and attached NICs are from two independent fully paginated APIs.
	PrimaryMembers []string
	Secondary      []Attachment
	Complete       bool
}
type Attachment struct{ ID, Instance string }
type Inventory struct {
	Instance string
	Groups   []Group
}
type RuleInput struct {
	Protocol    string
	SourceCIDR  string
	First, Last uint16
}
type Mutation struct {
	Group    string
	Addition *RuleInput
	RevokeID string
}
type Result struct{ State, RequestID string }
type Event struct {
	Timestamp                                                       time.Time
	Actor, Phase, Token, Group, Operation, RuleID, RequestID, State string
	Rule                                                            *RuleInput
}
type Audit interface {
	Record(context.Context, Event) error
	Owns(context.Context, string, string, string) (bool, error)
}
type Provider interface {
	Groups(ctx context.Context, region, instance string) ([]Group, error)
	Add(ctx context.Context, region, group string, input RuleInput, token string) (string, error)
	Revoke(ctx context.Context, region, group, ruleID string) (string, error)
}
type Preview struct {
	Token, Group, Instance, Operation string
	Rule                              *RuleInput
	RuleID                            string
	Expires                           time.Time
}
type plan struct {
	Preview
	digest, actor string
}
type Service struct {
	cfg     Config
	p       Provider
	audit   Audit
	now     func() time.Time
	mu      sync.Mutex
	pending map[string]plan
}

func New(c Config, p Provider, a Audit) (*Service, error) {
	if !regionID.MatchString(c.Region) || !instanceID.MatchString(c.Instance) || p == nil {
		return nil, ErrScope
	}
	if c.WriteGroup != "" && !groupID.MatchString(c.WriteGroup) {
		return nil, ErrScope
	}
	if c.ApprovedWriteBinding && (!c.TrustedMembershipInventory || c.WriteGroup == "" || len(c.ProtectedPorts) == 0 || a == nil) {
		return nil, ErrScope
	}
	c.ProtectedPorts = slices.Clone(c.ProtectedPorts)
	return &Service{cfg: c, p: p, audit: a, now: time.Now, pending: make(map[string]plan)}, nil
}
func (s *Service) Read(ctx context.Context) (Inventory, error) {
	groups, e := s.p.Groups(ctx, s.cfg.Region, s.cfg.Instance)
	if e != nil {
		return Inventory{}, e
	}
	return Inventory{Instance: s.cfg.Instance, Groups: groups}, nil
}
func (s *Service) concrete(in RuleInput) (RuleInput, error) {
	in.Protocol = strings.ToUpper(in.Protocol)
	p, e := netip.ParsePrefix(in.SourceCIDR)
	if e != nil || p.Addr().Is4In6() || p != p.Masked() || p.String() != in.SourceCIDR ||
		(p.Addr().Is4() && p.Bits() < 24) || (p.Addr().Is6() && p.Bits() < 64) ||
		in.First == 0 || in.Last < in.First || uint32(in.Last)-uint32(in.First) > 31 ||
		(in.Protocol != "TCP" && in.Protocol != "UDP") {
		return RuleInput{}, ErrRule
	}
	for _, x := range s.cfg.ProtectedPorts {
		if x >= in.First && x <= in.Last {
			return RuleInput{}, ErrRule
		}
	}
	return in, nil
}
func (s *Service) writableGroup(ctx context.Context, id string) (Group, error) {
	if !s.cfg.ApprovedWriteBinding || id != s.cfg.WriteGroup {
		return Group{}, ErrScope
	}
	inv, e := s.Read(ctx)
	if e != nil {
		return Group{}, e
	}
	return s.writableInventory(inv, id)
}

func (s *Service) writableInventory(inv Inventory, id string) (Group, error) {
	if !s.cfg.ApprovedWriteBinding || id == "" || id != s.cfg.WriteGroup || inv.Instance != s.cfg.Instance {
		return Group{}, ErrScope
	}
	var out *Group
	for i := range inv.Groups {
		g := &inv.Groups[i]
		if g.ID == id {
			if out != nil {
				return Group{}, ErrScope
			}
			out = g
		}
	}
	if out == nil || !out.Complete || out.RulesPossiblyTruncated || out.Region != s.cfg.Region || !vpcID.MatchString(out.VPC) ||
		!slices.Equal(out.PrimaryMembers, []string{s.cfg.Instance}) {
		return Group{}, ErrScope
	}
	seen := map[string]bool{}
	for _, eni := range out.Secondary {
		if !eniID.MatchString(eni.ID) || eni.Instance != s.cfg.Instance || seen[eni.ID] {
			return Group{}, ErrScope
		}
		seen[eni.ID] = true
	}
	for _, r := range out.Rules {
		if !ruleID.MatchString(r.ID) || len(r.Evidence) != 64 || seen[r.ID] {
			return Group{}, ErrScope
		}
		seen[r.ID] = true
	}
	return *out, nil
}
func snapshot(g Group) string {
	g.Rules = slices.Clone(g.Rules)
	g.Secondary = slices.Clone(g.Secondary)
	slices.SortFunc(g.Rules, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(g.Secondary, func(a, b Attachment) int { return strings.Compare(a.ID, b.ID) })
	b, _ := json.Marshal(g)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (i RuleInput) portRange() string {
	return strconv.Itoa(int(i.First)) + "/" + strconv.Itoa(int(i.Last))
}
func sameRule(r Rule, i RuleInput) bool {
	return !r.Specialty && r.Direction == "ingress" && strings.EqualFold(r.Protocol, i.Protocol) &&
		strings.EqualFold(r.Policy, "accept") && r.NIC == "intranet" && r.Range == i.portRange() &&
		((r.SourceCIDR == i.SourceCIDR && r.IPv6SourceCIDR == "") || (r.IPv6SourceCIDR == i.SourceCIDR && r.SourceCIDR == ""))
}
func (s *Service) find(g Group, m Mutation) (*RuleInput, error) {
	if m.Addition != nil {
		if m.RevokeID != "" {
			return nil, ErrRule
		}
		i, e := s.concrete(*m.Addition)
		if e != nil {
			return nil, e
		}
		for _, r := range g.Rules {
			if sameRule(r, i) {
				return nil, ErrUnchanged
			}
		}
		return &i, nil
	}
	if !ruleID.MatchString(m.RevokeID) {
		return nil, ErrRule
	}
	for _, r := range g.Rules {
		if r.ID == m.RevokeID && managed.MatchString(r.Description) {
			before, after, ok := strings.Cut(r.Range, "/")
			first, e1 := strconv.ParseUint(before, 10, 16)
			last, e2 := strconv.ParseUint(after, 10, 16)
			if !ok || e1 != nil || e2 != nil {
				return nil, ErrRule
			}
			cidr := r.SourceCIDR
			if cidr == "" {
				cidr = r.IPv6SourceCIDR
			}
			i, e := s.concrete(RuleInput{r.Protocol, cidr, uint16(first), uint16(last)})
			if e != nil || !sameRule(r, i) || r.Priority != "100" {
				return nil, ErrRule
			}
			return &i, nil
		}
	}
	return nil, ErrRule
}
func (s *Service) Preview(ctx context.Context, actor string, m Mutation) (Preview, error) {
	// actor must be injected by the caller after verifying the owner role and CSRF.
	if actor == "" || len(actor) > 128 {
		return Preview{}, ErrScope
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, p := range s.pending {
		if !s.now().Before(p.Expires) {
			delete(s.pending, id)
		}
	}
	if len(s.pending) >= 64 {
		return Preview{}, ErrPreview
	}
	g, e := s.writableGroup(ctx, m.Group)
	if e != nil {
		return Preview{}, e
	}
	i, e := s.find(g, m)
	if e != nil {
		return Preview{}, e
	}
	if m.RevokeID != "" {
		var provenance string
		for _, r := range g.Rules {
			if r.ID == m.RevokeID {
				provenance = strings.TrimPrefix(r.Description, "Openaige OPS ")
			}
		}
		owned, err := s.audit.Owns(ctx, g.ID, m.RevokeID, provenance)
		if err != nil {
			return Preview{}, ErrAudit
		}
		if !owned {
			return Preview{}, ErrRule
		}
	}
	var secret [16]byte
	if _, e = rand.Read(secret[:]); e != nil {
		return Preview{}, e
	}
	op := "allow"
	if m.RevokeID != "" {
		op = "revoke"
	}
	v := Preview{hex.EncodeToString(secret[:]), g.ID, s.cfg.Instance, op, i, m.RevokeID, s.now().Add(90 * time.Second)}
	s.pending[v.Token] = plan{v, snapshot(g), actor}
	v.Rule = &RuleInput{Protocol: i.Protocol, SourceCIDR: i.SourceCIDR, First: i.First, Last: i.Last}
	return v, nil
}
func (s *Service) Apply(ctx context.Context, actor, token string) (Result, error) {
	return s.applyChecked(ctx, actor, token, func() bool { return true })
}

func (s *Service) applyChecked(ctx context.Context, actor, token string, guard func() bool) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[token]
	if !ok || p.actor != actor || !s.now().Before(p.Expires) {
		return Result{}, ErrPreview
	}
	delete(s.pending, token)
	g, e := s.writableGroup(ctx, p.Group)
	if e != nil {
		return Result{}, e
	}
	if snapshot(g) != p.digest {
		return Result{}, ErrStale
	}
	// Inventory verification and durable auditing may each outlive the preview.
	// Recheck both the caller and the original deadline at the two commit gates.
	commitReady := func() error {
		if ctx.Err() != nil || !guard() {
			return ErrScope
		}
		if !s.now().Before(p.Expires) {
			return ErrPreview
		}
		return nil
	}
	if err := commitReady(); err != nil {
		return Result{}, err
	}
	audit := Event{s.now(), actor, "intent", token, p.Group, p.Operation, p.RuleID, "", "", p.Rule}
	if s.audit.Record(ctx, audit) != nil {
		return Result{}, ErrAudit
	}
	if err := commitReady(); err != nil {
		audit.Timestamp = s.now()
		audit.Phase = "result"
		audit.State = "cancelled_before_cloud"
		if err == ErrPreview {
			audit.State = "expired_before_cloud"
		}
		ac, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if s.audit.Record(ac, audit) != nil {
			return Result{}, ErrAudit
		}
		return Result{}, err
	}
	var id string
	if p.Operation == "allow" {
		id, e = s.p.Add(ctx, g.Region, g.ID, *p.Rule, token)
	} else {
		id, e = s.p.Revoke(ctx, g.Region, g.ID, p.RuleID)
	}
	// Directly re-read provider: do not retry changes after a timeout or bad acknowledgement.
	post, re := s.writableGroup(ctx, p.Group)
	state := "unknown"
	if re == nil && e == nil && id != "" {
		added, removed := diff(g, post)
		if p.Operation == "allow" && len(added) == 1 && len(removed) == 0 && sameRule(added[0], *p.Rule) &&
			added[0].Priority == "100" && added[0].Description == "Openaige OPS "+token {
			audit.RuleID = added[0].ID
			state = "confirmed"
		}
		if p.Operation == "revoke" && len(added) == 0 && len(removed) == 1 && removed[0].ID == p.RuleID {
			state = "confirmed"
		}
	}
	audit.Timestamp = s.now()
	audit.Phase = "result"
	audit.RequestID = id
	audit.State = state
	result := Result{state, id}
	// Result audit is attempted without the browser's cancellation, with a strict deadline.
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if s.audit.Record(auditCtx, audit) != nil {
		return result, fmt.Errorf("%w: result audit was not persisted", ErrUnknown)
	}
	if state != "confirmed" {
		return result, ErrUnknown
	}
	return result, nil
}
func diff(a, b Group) (added, removed []Rule) {
	find := func(r Rule, others []Rule) bool {
		for _, x := range others {
			if x.ID == r.ID && x.Evidence == r.Evidence {
				return true
			}
		}
		return false
	}
	for _, r := range a.Rules {
		if !find(r, b.Rules) {
			removed = append(removed, r)
		}
	}
	for _, r := range b.Rules {
		if !find(r, a.Rules) {
			added = append(added, r)
		}
	}
	return
}
