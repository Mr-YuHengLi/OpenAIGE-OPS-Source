package state

// Offline staging only: this package has no HTTP route or command for importing
// a legacy installation. The reader receives bytes, never legacy state paths.
// A single HEAD replacement publishes all versions to a newly initialized,
// private installation; a failed attempt cannot leave a partial visible site.
import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"slices"
)

const shadowKey = "compat/5188"

var oldID = regexp.MustCompile("^[a-f0-9]{24}$")
var oldSlot = regexp.MustCompile("^[a-f0-9]{16}$")

type legacyDaily struct {
	Daily
	Kind, Generation string
	EnabledAt        int64
}
type legacyImage struct {
	At, Changed, Bytes       int64
	Revision, Image, Release string
	Enabled                  bool
	Names                    []string
	QuotaMiB                 int
	Files                    map[string]Entry
	Backup, Health           legacyDaily
}
type oldCertificate struct {
	Name, Fingerprint, Reference string
	Enabled                      bool
}
type oldClient struct {
	Slot, Fingerprint, Status, Policy string
	Registration                      *LegacyRegistration `json:",omitempty"`
}
type oldArchive struct {
	ID, Digest string
	Size       int64
}
type external struct {
	Schema, Source, Site string
	Certificates         []oldCertificate
	Clients              []oldClient
	Backups              []oldArchive
}
type imageMap struct {
	external
	Versions []legacyImage
}
type mapping struct {
	Revision, Release, Image, Version string
	At                                int64
}
type shadow struct {
	external
	Manifest string
	History  []mapping
}

func parseImage(data []byte, pin, source string) (imageMap, error) {
	var m imageMap
	if len(data) > 12<<20 || !digestPattern.MatchString(source) || pin != digest(data) {
		return m, ErrUnsafe
	}
	// Match the canonical, pinned interchange object. Reject duplicate keys and
	// trailing values, including those that an ordinary JSON unmarshal would merge.
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var raw map[string]any
	if d.Decode(&raw) != nil || d.Decode(new(any)) != io.EOF {
		return m, ErrBad
	}
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	enc.SetEscapeHTML(false)
	if enc.Encode(raw) != nil || !bytes.Equal(bytes.TrimSuffix(canonical.Bytes(), []byte("\n")), data) {
		return m, ErrBad
	}
	strict := json.NewDecoder(bytes.NewReader(data))
	strict.DisallowUnknownFields()
	if strict.Decode(&m) != nil || m.Schema != "Openaige.5188.static-shadow.v1" || m.Source != source ||
		!ValidSiteID(m.Site) || m.Certificates == nil || m.Clients == nil || m.Backups == nil ||
		len(m.Versions) == 0 || len(m.Versions) > 256 {
		return m, ErrBad
	}
	return m, nil
}

func (d legacyDaily) valid(kind string, end int64) bool {
	return d.Kind == kind && clockText.MatchString(d.At) && d.EnabledAt >= 0 && d.EnabledAt <= end && (d.Generation == "" || oldID.MatchString(d.Generation))
}
func (c external) checkRefs(names []string) error {
	certs := map[string]bool{}
	for _, v := range c.Certificates {
		if !slices.Contains(names, v.Name) || certs[v.Name] || !digestPattern.MatchString(v.Reference) || !digestPattern.MatchString(v.Fingerprint) {
			return ErrUnsafe
		}
		certs[v.Name] = true
	}
	known := map[string]bool{}
	for _, v := range c.Clients {
		if known[v.Slot] || known[v.Fingerprint] || !digestPattern.MatchString(v.Policy) || !v.validDeclaration(c.Site) {
			return ErrUnsafe
		}
		known[v.Slot] = true
		if v.Fingerprint != "" {
			known[v.Fingerprint] = true
		}
	}
	for _, v := range c.Backups {
		if !oldID.MatchString(v.ID) || known[v.ID] || !digestPattern.MatchString(v.Digest) || v.Size <= 0 {
			return ErrUnsafe
		}
		known[v.ID] = true
	}
	return nil
}
func (s *Store) StageStatic(head, source, pin string, data []byte, read func(string, string) ([]byte, error)) (string, error) {
	m, e := parseImage(data, pin, source)
	if e != nil || read == nil {
		return "", ErrUnsafe
	}
	current := m.Versions[len(m.Versions)-1]
	if current.Release == "" || m.checkRefs(current.Names) != nil {
		return "", ErrUnsafe
	}
	return s.event(head, "owner", "shadow.stage", m.Site, func(c *commit) error {
		if c.Revision != 2 || len(c.Sites) != 0 || len(c.Settings) != 0 {
			return ErrConflict
		}
		keep := shadow{external: m.external, Manifest: pin}
		if key, e := s.keep("objects", data); e != nil || key != pin {
			return ErrUnsafe
		}
		var last int64
		seen := map[string]bool{}
		releases := map[string]string{}
		for _, v := range m.Versions {
			if !oldID.MatchString(v.Revision) || seen[v.Revision] || !digestPattern.MatchString(v.Image) || v.At < last || v.At <= 0 ||
				!v.Backup.valid("backup", v.At) || !v.Health.valid("health", v.At) {
				return ErrBad
			}
			last = v.At
			seen[v.Revision] = true
			link := mapping{Revision: v.Revision, Image: v.Image, At: v.At, Release: v.Release}
			if v.Release == "" {
				if len(c.Sites) != 0 || v.Enabled || v.Bytes != 0 || v.QuotaMiB != 0 || v.Changed != 0 || len(v.Files) != 0 || len(v.Names) != 0 {
					return ErrUnsafe
				}
				keep.History = append(keep.History, link)
				continue
			}
			if !oldID.MatchString(v.Release) || v.Changed <= 0 || v.Changed > v.At {
				return ErrUnsafe
			}
			view := Site{ID: m.Site, Names: v.Names, Enabled: v.Enabled, Changed: v.Changed, QuotaMiB: v.QuotaMiB, Bytes: v.Bytes, Files: v.Files}
			if view.check() != nil {
				return ErrUnsafe
			}
			domains := map[string]bool{}
			for _, d := range v.Names {
				if domains[d] {
					return ErrUnsafe
				}
				domains[d] = true
			}
			// A release ID is immutable even when only the alias or the schedule changed.
			raw, err := json.Marshal(v.Files)
			if err != nil {
				return err
			}
			proof := digest(raw)
			if before, ok := releases[v.Release]; ok {
				if before != proof {
					return ErrUnsafe
				}
			} else {
				for filename, entry := range v.Files {
					if entry.Folder {
						continue
					}
					b, err := read(v.Release, filename)
					if err != nil || int64(len(b)) != entry.Size || digest(b) != entry.Digest {
						return ErrUnsafe
					}
					if key, err := s.keep("objects", b); err != nil || key != entry.Digest {
						return ErrUnsafe
					}
				}
				releases[v.Release] = proof
			}
			if err := s.saveVersionAt(c, view, v.Changed); err != nil {
				return err
			}
			link.Version = c.Sites[m.Site]
			keep.History = append(keep.History, link)
		}
		list := []Job{}
		for _, t := range []legacyDaily{current.Backup, current.Health} {
			list = append(list, Job{Daily: t.Daily, Kind: t.Kind, Origin: "legacy", Ref: current.Image})
		}
		if err := storeJobs(c, m.Site, list); err != nil {
			return err
		}
		packed, err := json.Marshal(keep)
		if err != nil {
			return err
		}
		c.Settings[shadowKey] = packed
		return s.shadowGate(*c, true)
	})
}
func retention(c commit) (shadow, error) {
	raw, ok := c.Settings[shadowKey]
	if !ok {
		return shadow{}, nil
	}
	var p shadow
	if json.Unmarshal(raw, &p) != nil || p.Schema != "Openaige.5188.static-shadow.v1" || !ValidSiteID(p.Site) || !digestPattern.MatchString(p.Source) ||
		!digestPattern.MatchString(p.Manifest) || len(p.History) == 0 || len(p.History) > 256 {
		return p, ErrUnsafe
	}
	return p, nil
}
func (r shadow) bound(d Domain) bool {
	for _, cert := range r.Certificates {
		if cert.Name == d.Name {
			return true
		}
	}
	return false
}
func (s *Store) shadowGate(c commit, full bool) error {
	if c.Settings[shadowKey] == nil {
		return nil
	}
	keep, e := retention(c)
	if e != nil {
		return e
	}
	site, e := s.site(c, keep.Site)
	if e != nil || keep.checkRefs(site.Names) != nil {
		return invalid("原站点及证书仍由旧系统保管，不能移除或转移")
	}
	for _, cert := range keep.Certificates {
		if c.Settings[(Domain{keep.Site, cert.Name}).id()] != nil {
			return ErrDenied
		}
	}
	active, e := agents(c)
	if e != nil {
		return e
	}
	for _, p := range keep.Clients {
		if _, ok := active[p.Fingerprint]; ok {
			return invalid("此公钥已经由原系统保管，请勿重复授权")
		}
	}
	plan, e := jobs(c, keep.Site)
	if e != nil || plan[0].Origin != "legacy" || plan[1].Origin != "legacy" {
		return ErrUnsafe
	}
	if !full {
		return nil
	}
	original, e := s.get("objects", keep.Manifest, 12<<20)
	if e != nil {
		return ErrUnsafe
	}
	source, e := parseImage(original, keep.Manifest, keep.Source)
	if e != nil || source.Site != keep.Site || len(source.Versions) != len(keep.History) {
		return ErrUnsafe
	}
	info, _ := json.Marshal(source.external)
	proof, _ := json.Marshal(keep.external)
	if !bytes.Equal(info, proof) {
		return ErrUnsafe
	}
	last := source.Versions[len(source.Versions)-1]
	if plan[0].Daily != last.Backup.Daily || plan[1].Daily != last.Health.Daily || plan[0].Ref != last.Image || plan[1].Ref != last.Image {
		return ErrUnsafe
	}
	checked := map[string]bool{}
	for i, link := range keep.History {
		before := source.Versions[i]
		if link.Revision != before.Revision || link.Release != before.Release || link.Image != before.Image || link.At != before.At {
			return ErrUnsafe
		}
		if link.Release == "" {
			if link.Version != "" {
				return ErrUnsafe
			}
			continue
		}
		canonical := Site{ID: keep.Site, Names: before.Names, Enabled: before.Enabled, Changed: before.Changed, QuotaMiB: before.QuotaMiB, Files: before.Files, Bytes: before.Bytes}
		body, e := json.Marshal(canonical)
		if e != nil || digest(body) != link.Version {
			return ErrUnsafe
		}
		if !checked[link.Version] {
			v, e := s.site(commit{Sites: map[string]string{keep.Site: link.Version}}, keep.Site)
			if e != nil || s.verifySite(v) != nil {
				return ErrUnsafe
			}
			checked[link.Version] = true
		}
	}
	return nil
}
