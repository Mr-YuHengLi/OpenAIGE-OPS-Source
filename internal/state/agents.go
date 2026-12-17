package state

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"unicode"
)

type Grant struct {
	Read, Write, Delete, Publish, Configure, Rollback bool
}
type Agent struct {
	Fingerprint, Label string
	PublicKey          []byte
	Metrics, Active    bool
	Sites              map[string]Grant
	Generation         string
}
type AgentEdit struct {
	Action string
	Client Agent
}
type ExternalClient struct {
	Fingerprint, Status string
	Default             bool
	Registration        *LegacyRegistration
}
type AgentList struct {
	Retained []ExternalClient
	Head     string
	Clients  map[string]Agent
}

func agents(c commit) (map[string]Agent, error) {
	out := make(map[string]Agent)
	if p, ok := c.Settings["agents"]; ok {
		if json.Unmarshal(p, &out) != nil || out == nil {
			return nil, ErrUnsafe
		}
	}
	for id, v := range out {
		if len(v.PublicKey) != ed25519.PublicKeySize || digest(v.PublicKey) != id || v.Fingerprint != id || v.Generation == "" || v.Sites == nil {
			return nil, ErrUnsafe
		}
	}
	return out, nil
}
func (st *Store) Agents() (AgentList, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	list, err := agents(st.tip)
	out := AgentList{Head: st.head, Clients: list, Retained: []ExternalClient{}}
	if err != nil {
		return out, err
	}
	held, e := retention(st.tip)
	if e != nil {
		return AgentList{}, e
	}
	for _, v := range held.Clients {
		out.Retained = append(out.Retained, ExternalClient{v.Fingerprint, v.Status, v.Slot == "default", v.Registration})
	}
	return out, nil
}
func (st *Store) EditAgent(head string, x AgentEdit) (string, error) {
	client := x.Client
	key := digest(client.PublicKey)
	if len(client.PublicKey) != ed25519.PublicKeySize || client.Fingerprint != key {
		return "", invalid("公钥与指纹不匹配")
	}
	return st.event(head, "owner", "client."+x.Action, key, func(c *commit) error {
		list, e := agents(*c)
		if e != nil {
			return e
		}
		current, ok := list[key]
		switch x.Action {
		case "add":
			if ok {
				return invalid("公钥已添加，请直接编辑权限")
			}
			if len(list) >= 64 {
				return invalid("已达到本机接入上限")
			}
		case "edit", "delete":
			if !ok || current.Generation != client.Generation {
				return ErrConflict
			}
		default:
			return ErrBad
		}
		if x.Action == "delete" {
			delete(list, key)
		} else {
			client.Label = strings.TrimSpace(client.Label)
			if client.Label == "" || len(client.Label) > 120 || strings.IndexFunc(client.Label, unicode.IsControl) >= 0 {
				return invalid("请填写智能体名称")
			}
			if client.Sites == nil {
				client.Sites = map[string]Grant{}
			}
			for site, g := range client.Sites {
				if _, ok := c.Sites[site]; !ok {
					return invalid("授权网站已发生变化")
				}
				if !g.Read {
					return invalid("请先授权读取所选网站")
				}
			}
			client.Generation = nonce()
			list[key] = client
		}
		c.Settings["agents"], e = json.Marshal(list)
		return e
	})
}
func removeBindings(c *commit, site string) error {
	list, e := agents(*c)
	if e != nil {
		return e
	}
	for id, client := range list {
		if _, ok := client.Sites[site]; ok {
			delete(client.Sites, site)
			client.Generation = nonce()
			list[id] = client
		}
	}
	c.Settings["agents"], e = json.Marshal(list)
	return e
}
func requireClient(c commit, id, generation string) (Agent, error) {
	list, e := agents(c)
	if e != nil {
		return Agent{}, e
	}
	client, ok := list[id]
	if !ok || !client.Active || client.Generation != generation {
		return Agent{}, ErrDenied
	}
	return client, nil
}
func (st *Store) AgentSnapshot(id, generation string) (Snapshot, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	current, e := requireClient(st.tip, id, generation)
	if e != nil {
		return Snapshot{}, e
	}
	result := Snapshot{Head: st.head, Revision: st.tip.Revision, Sites: []Site{}, Serving: map[string]Destination{}}
	for site, grant := range current.Sites {
		if !grant.Read {
			continue
		}
		item, e := st.site(st.tip, site)
		if e != nil {
			return Snapshot{}, e
		}
		r, e := routing(st.tip, site)
		if e != nil {
			return Snapshot{}, e
		}
		if !r.Active.Static() {
			result.Serving[site] = Destination{Alias: r.Active.Alias, Runtime: r.Active.Runtime}
		}
		result.Sites = append(result.Sites, item)
	}
	return result, nil
}
func (st *Store) AgentRead(id, generation, site, name string) ([]byte, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	current, e := requireClient(st.tip, id, generation)
	if e != nil {
		return nil, e
	}
	if !current.Sites[site].Read {
		return nil, ErrDenied
	}
	return st.read(st.tip, site, name, false)
}
func (st *Store) AgentHistory(id, generation, site string) ([]Version, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	current, e := requireClient(st.tip, id, generation)
	if e != nil {
		return nil, e
	}
	if !current.Sites[site].Read {
		return nil, ErrDenied
	}
	return st.history(site)
}
func (st *Store) AgentChange(id, generation, head string, x Change) (string, error) {
	return st.change(head, "agent:"+id, x, func(c commit) error {
		current, e := requireClient(c, id, generation)
		if e != nil {
			return e
		}
		g := current.Sites[x.ID]
		if !g.Read {
			return ErrDenied
		}
		switch x.Action {
		case "mkdir", "move", "write":
			if g.Write {
				return nil
			}
		case "unlink":
			if g.Delete {
				return nil
			}
		case "publish":
			if g.Publish {
				return nil
			}
		case "configure":
			if g.Configure {
				return nil
			}
		case "rollback":
			if g.Rollback {
				return nil
			}
		}
		return ErrDenied
	})
}
