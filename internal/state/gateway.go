package state

// The file history and the serving target have separate owners. Restoring a ZIP
// or publishing an earlier release must never switch the site to another daemon.
import (
	"encoding/json"
	"slices"
)

type Destination struct{ Alias, Runtime, Seal string }
type Routing struct{ Active, Previous Destination }
type RouteView struct {
	Head string
	Routing
	Ready   bool
	Options []Destination
}

func (d Destination) Static() bool { return d == Destination{} }
func (d Destination) Valid() bool {
	return d.Static() || ValidSiteID(d.Alias) && digestPattern.MatchString(d.Seal) && slices.Contains([]string{"proxy", "python", "php", "node"}, d.Runtime)
}
func routing(c commit, id string) (Routing, error) {
	var r Routing
	if _, ok := c.Sites[id]; !ok {
		return r, ErrMissing
	}
	if b, ok := c.Settings["route/"+id]; ok {
		if json.Unmarshal(b, &r) != nil || !r.Active.Valid() || !r.Previous.Valid() || r.Active == r.Previous {
			return Routing{}, ErrUnsafe
		}
	}
	return r, nil
}
func (s *Store) Routes(id string) (RouteView, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stopped {
		return RouteView{}, ErrUnsafe
	}
	r, e := routing(s.tip, id)
	return RouteView{Head: s.head, Routing: r, Options: []Destination{}}, e
}
func (s *Store) Switch(head, id string, next Destination) (string, error) {
	if !next.Valid() || !ValidSiteID(id) {
		return "", ErrBad
	}
	return s.event(head, "owner", "route.switch", id, func(c *commit) error {
		old, e := routing(*c, id)
		if e != nil {
			return e
		}
		if next == old.Active {
			return ErrConflict
		}
		legacy, e := retention(*c)
		if e != nil {
			return e
		}
		if legacy.Site == id {
			return invalid("原站点尚未移交，此处不能接管路由")
		}
		current, e := s.site(*c, id)
		if e != nil {
			return e
		}
		if next.Static() && current.Enabled {
			if f, ok := current.Files["index.html"]; !ok || f.Folder {
				return invalid("切换前请发布静态首页，或先暂停网站")
			}
		}
		c.Settings["route/"+id], e = json.Marshal(Routing{Active: next, Previous: old.Active})
		return e
	})
}

// Selected contains no credentials. Callers recheck this exact snapshot after
// the application responds to discard a late response after a switch/pause.
type Selected struct {
	ID, Version string
	To          Destination
}

func (s *Store) delivery(current Site, filename string) (Selected, []byte, error) {
	if !current.Enabled {
		return Selected{}, nil, ErrMissing
	}
	r, e := routing(s.tip, current.ID)
	if e != nil {
		return Selected{}, nil, e
	}
	choice := Selected{ID: current.ID, Version: current.Version, To: r.Active}
	if !choice.To.Static() {
		return choice, nil, nil
	}
	f, ok := current.Files[filename]
	if !ok || f.Folder {
		return Selected{}, nil, ErrMissing
	}
	data, e := s.get("objects", f.Digest, MaxFile)
	return choice, data, e
}
func (s *Store) ServeSite(id, filename string) (Selected, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stopped {
		return Selected{}, nil, ErrUnsafe
	}
	current, e := s.site(s.tip, id)
	if e != nil {
		return Selected{}, nil, e
	}
	return s.delivery(current, filename)
}
