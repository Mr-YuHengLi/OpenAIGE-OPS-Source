package panel

// A short, read-only tour can be armed ONLY from the operator socket. No
// authority comes from a URL, user-supplied identity header, or OS password.
// Trial challenges and sessions are disjoint from owner.Service; in particular,
// neither can be used for a local admin login, MCP, or a terminal handshake.
import (
	"crypto/subtle"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"openaige.dev/ops/internal/owner"
)

const (
	trialWindow    = 2 * time.Minute
	trialChallenge = 30 * time.Second
	trialDuration  = 20 * time.Minute
)

type trialTicket struct {
	key, csrf string
	until     time.Time
}
type shortAccess struct {
	mu                 sync.Mutex
	now                func() time.Time
	last, until        time.Time
	challenge, session trialTicket
}

func (a *shortAccess) retire() {
	a.until = time.Time{}
	a.session, a.challenge = trialTicket{}, trialTicket{}
}

// No persistence: random challenges, grant, and live ticket all disappear on
// restart. UTC rollback retires the entire chain even if a deadline is pending.
func (a *shortAccess) check() time.Time {
	now := a.now()
	if now.Before(a.last) || (!a.last.IsZero() && now.UnixNano() < a.last.UnixNano()) {
		a.retire()
	}
	a.last = now
	if !now.Before(a.until) {
		a.until = time.Time{}
		a.challenge = trialTicket{}
	}
	if !now.Before(a.challenge.until) {
		a.challenge = trialTicket{}
	}
	if !now.Before(a.session.until) {
		a.session = trialTicket{}
	}
	return now
}
func (a *shortAccess) operator(command string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.check()
	switch command {
	case "arm":
		if !a.until.IsZero() || !a.session.until.IsZero() {
			return "busy"
		}
		a.until = now.Add(trialWindow)
		log.Print("workspace tour: operator armed one read-only visit")
	case "revoke":
		a.retire()
		log.Print("workspace tour: operator revoked access")
	case "status":
	default:
		return "invalid"
	}
	if !a.until.IsZero() {
		return "armed"
	}
	if a.session.key != "" {
		return "viewing"
	}
	return "off"
}

func (s *Handler) unauthenticated(w http.ResponseWriter, r *http.Request, message string) {
	if a := s.trial; a != nil && r.Context().Value(acceptedOwner{}) == true && r.Method == "GET" && r.URL.Path == "/api/session" {
		a.mu.Lock()
		now := a.check()
		left := int(a.until.Sub(now) / time.Second)
		a.mu.Unlock()
		if left > 0 {
			reply(w, 401, map[string]any{"error": message, "OfferSeconds": left})
			return
		}
	}
	problem(w, 401, message)
}

func sameProof(got, want string) bool {
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// The unmodified gateway seals the path-scoped, short-lived challenge cookie
// with the current owner's opaque session ID and epoch as additional data.
// A challenge alone cannot read anything and is never itself a session.
func (s *Handler) exchange(w http.ResponseWriter, r *http.Request, action string) {
	a := s.trial
	refuse := func() { problem(w, 403, "临时入口已关闭或凭据失效。请重新加载。") }
	if a == nil || r.Context().Value(acceptedOwner{}) != true {
		refuse()
		return
	}
	var key string
	if c, err := r.Cookie(cookie); err == nil {
		key = c.Value
		if _, valid := s.auth.Check(key, false); valid {
			refuse()
			return
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.check()
	if a.until.Sub(now) < time.Second {
		refuse()
		return
	}
	switch action {
	case "begin":
		if a.challenge.key != "" {
			// Only the same owner+epoch can resume an interrupted handshake.
			if !sameProof(key, a.challenge.key) {
				problem(w, 409, "另一个窗口正在进入，请稍后重试。")
				return
			}
		} else {
			expires := now.Add(trialChallenge)
			if a.until.Before(expires) {
				expires = a.until
			}
			a.challenge = trialTicket{key: owner.Random(), csrf: owner.Random(), until: expires}
		}
		seconds := int(a.challenge.until.Sub(now) / time.Second)
		if seconds < 1 {
			refuse()
			return
		}
		http.SetCookie(w, ownerCookie(a.challenge.key, seconds))
		reply(w, 200, map[string]any{"Challenge": a.challenge.csrf, "ValidFor": seconds})
	case "accept":
		if !sameProof(key, a.challenge.key) || !sameProof(r.Header.Get("X-OPS-CSRF"), a.challenge.csrf) {
			refuse()
			return
		}
		a.retire()
		a.session = trialTicket{key: owner.Random(), csrf: owner.Random(), until: now.Add(trialDuration)}
		http.SetCookie(w, ownerCookie(a.session.key, int(trialDuration/time.Second)))
		log.Print("workspace tour: enrolled owner accepted one read-only visit")
		trialIdentity(w, a.session, now)
	default:
		refuse()
	}
}
func trialIdentity(w http.ResponseWriter, t trialTicket, now time.Time) {
	reply(w, 200, map[string]any{"Mode": "workspace", "User": "临时访问", "ReadOnly": true, "Remaining": int(t.until.Sub(now) / time.Second), "Until": t.until.Unix(), "CSRF": t.csrf, "PreviewPort": ""})
}

// The read capability is an explicit allowlist. Unknown and future routes do
// not inherit access. No contents, backup exports, database rows, signed RPCs,
// terminal sessions or credentials are accessible to a visit.
func (s *Handler) serveVisit(w http.ResponseWriter, r *http.Request, key string) bool {
	a := s.trial
	if a == nil || r.Context().Value(acceptedOwner{}) != true {
		return false
	}
	a.mu.Lock()
	now := a.check()
	if !sameProof(key, a.session.key) {
		a.mu.Unlock()
		return false
	}
	if r.Method == "POST" && r.URL.Path == "/api/end" && sameProof(r.Header.Get("X-OPS-CSRF"), a.session.csrf) {
		a.retire()
		a.mu.Unlock()
		log.Print("workspace tour: visitor exited")
		http.SetCookie(w, ownerCookie("", -1))
		reply(w, 200, map[string]bool{"Closed": true})
		return true
	}
	ticket := a.session
	a.mu.Unlock()
	if r.Method == "GET" {
		switch r.URL.Path {
		case "/api/session":
			trialIdentity(w, ticket, now)
			return true
		case "/api/sites":
			s.visitSites(w)
			return true
		case "/api/clients":
			s.visitClients(w)
			return true
		case "/api/resources", "/api/firewall", "/api/ssl", "/api/terminal":
			s.mux.ServeHTTP(w, r)
			return true
		}
	}
	problem(w, 403, "临时访问仅可查看概览和配置摘要，不能下载或修改。")
	return true
}

// Explicit projections keep file names, object digests, route seals, client
// keys and individual ACLs out of the visit. A future field is private by default.
func (s *Handler) visitSites(w http.ResponseWriter) {
	v, err := s.store.Snapshot()
	if err != nil {
		result(w, nil, err)
		return
	}
	type site struct {
		ID                      string
		Names                   []string
		Enabled, HasIndex       bool
		Changed, DBBytes, Bytes int64
		QuotaMiB, FileCount     int
	}
	records := make([]site, 0, len(v.Sites))
	serving := map[string]map[string]string{}
	for _, r := range v.Sites {
		_, home := r.Files["index.html"]
		records = append(records, site{r.ID, r.Names, r.Enabled, home, r.Changed, r.DBBytes, r.Bytes, r.QuotaMiB, len(r.Files)})
		if next, found := v.Serving[r.ID]; found {
			serving[r.ID] = map[string]string{"Runtime": next.Runtime}
		}
	}
	reply(w, 200, map[string]any{"Head": v.Head, "Sites": records, "Serving": serving})
}
func (s *Handler) visitClients(w http.ResponseWriter) {
	v, err := s.store.Agents()
	if err != nil {
		result(w, nil, err)
		return
	}
	type summary struct {
		Label     string
		Active    bool
		SiteCount int
	}
	rows := make([]summary, 0, len(v.Clients))
	for _, item := range v.Clients {
		rows = append(rows, summary{item.Label, item.Active, len(item.Sites)})
	}
	slices.SortFunc(rows, func(x, y summary) int { return strings.Compare(x.Label, y.Label) })
	reply(w, 200, map[string]any{"Head": v.Head, "Clients": rows})
}
