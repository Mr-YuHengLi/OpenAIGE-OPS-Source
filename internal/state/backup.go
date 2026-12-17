package state

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"openaige.dev/ops/internal/sqlite"
	"os"
	"slices"
	"time"
)

// Backups are independent, checksummed, uncompressed ZIPs. No archive is expanded into the filesystem.
const archiveMax int64 = (MaxQuotaMiB + 16) << 20

type Backup struct {
	Ref, Version                string
	At, Checked, Size, Database int64
	Files                       int
}
type Backups struct {
	Head    string
	Records []Backup
}
type BackupAction struct{ Action, Ref, Confirm string }
type manifest struct {
	Format string
	Site   Site
	DBHash string
}
type image struct {
	site    Site
	objects map[string]*zip.File
	db      *zip.File
}

func archives(c commit, id string) ([]Backup, error) {
	if _, ok := c.Sites[id]; !ok {
		return nil, ErrMissing
	}
	result := []Backup{}
	if raw, ok := c.Settings["backups/"+id]; ok {
		if json.Unmarshal(raw, &result) != nil || result == nil || len(result) > 24 {
			return nil, ErrUnsafe
		}
		for _, record := range result {
			if !digestPattern.MatchString(record.Ref) || !digestPattern.MatchString(record.Version) || record.Size < 1 || record.Size > archiveMax {
				return nil, ErrUnsafe
			}
		}
	}
	return result, nil
}
func (st *Store) Backups(id string) (Backups, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.stopped {
		return Backups{}, ErrUnsafe
	}
	list, e := archives(st.tip, id)
	return Backups{Head: st.head, Records: list}, e
}
func (st *Store) Export(id, ref string) (*os.File, int64, error) {
	view, e := st.Backups(id)
	if e != nil {
		return nil, 0, e
	}
	for _, record := range view.Records {
		if record.Ref == ref {
			file, e := st.openBlob("private", ref, record.Size)
			return file, record.Size, e
		}
	}
	return nil, 0, ErrMissing
}
func (st *Store) archive(ctx context.Context, head, id string, to io.Writer) error {
	st.mu.RLock()
	if head != st.head || st.stopped {
		st.mu.RUnlock()
		return ErrConflict
	}
	s, e := st.site(st.tip, id)
	if e != nil {
		st.mu.RUnlock()
		return e
	}
	db, e := st.database(st.tip, s)
	st.mu.RUnlock()
	if e != nil {
		return e
	}
	if db != nil {
		defer db.Close()
	}
	free, e := st.free()
	if e != nil || free < s.Bytes+s.DBBytes+(512<<20) {
		return invalid("磁盘可写空间不足，需另保留至少 512 MiB")
	}
	z := zip.NewWriter(to)
	put := func(name string, src io.Reader) error {
		w, e := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if e != nil {
			return e
		}
		if src != nil {
			_, e = io.Copy(w, src)
		}
		return e
	}
	plan := manifest{Format: "openaige.site.v1", Site: s}
	if db != nil {
		hash := sha256.New()
		if e = put("database/site.sqlite", io.TeeReader(db, hash)); e != nil {
			return e
		}
		plan.DBHash = hex.EncodeToString(hash.Sum(nil))
	}
	encoded, e := json.Marshal(plan)
	if e != nil {
		return e
	}
	if e = put("manifest.json", bytes.NewReader(encoded)); e != nil {
		return e
	}
	keys := make([]string, 0, len(s.Files))
	for p := range s.Files {
		keys = append(keys, p)
	}
	slices.Sort(keys)
	for _, p := range keys {
		if e = ctx.Err(); e != nil {
			return e
		}
		v := s.Files[p]
		if v.Folder {
			if e = put("files/"+p+"/", nil); e != nil {
				return e
			}
			continue
		}
		f, e := st.openBlob("objects", v.Digest, v.Size)
		if e != nil {
			return e
		}
		e = put("files/"+p, f)
		f.Close()
		if e != nil {
			return e
		}
	}
	return z.Close()
}

func verifyPart(f *zip.File, hash string) error {
	r, e := f.Open()
	if e != nil {
		return ErrUnsafe
	}
	defer r.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(r, int64(f.UncompressedSize64)+1))
	if e != nil || uint64(n) != f.UncompressedSize64 || hex.EncodeToString(h.Sum(nil)) != hash {
		return ErrUnsafe
	}
	return nil
}
func (st *Store) inspectArchive(ctx context.Context, id string, file io.ReaderAt, size int64) (image, error) {
	var out image
	zipfile, e := zip.NewReader(file, size)
	if e != nil || len(zipfile.File) > MaxFiles+2 || size > archiveMax {
		return out, ErrUnsafe
	}
	parts := make(map[string]*zip.File)
	total := uint64(0)
	for _, f := range zipfile.File {
		if _, ok := parts[f.Name]; ok || f.Method != zip.Store || f.UncompressedSize64 > sqlite.MaxBytes {
			return out, ErrUnsafe
		}
		total += f.UncompressedSize64
		if total > uint64(archiveMax) {
			return out, ErrUnsafe
		}
		parts[f.Name] = f
	}
	doc := parts["manifest.json"]
	if doc == nil || doc.UncompressedSize64 > 4<<20 {
		return out, ErrUnsafe
	}
	body, e := doc.Open()
	if e != nil {
		return out, ErrUnsafe
	}
	defer body.Close()
	var plan manifest
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if dec.Decode(&plan) != nil || dec.Decode(new(any)) != io.EOF || plan.Format != "openaige.site.v1" || plan.Site.ID != id || plan.Site.check() != nil || !digestPattern.MatchString(plan.Site.Version) {
		return out, ErrUnsafe
	}
	saved := plan.Site
	saved.Version = ""
	raw, e := json.Marshal(saved)
	if e != nil || digest(raw) != plan.Site.Version {
		return out, ErrUnsafe
	}
	delete(parts, "manifest.json")
	out.site = plan.Site
	if out.site.DBBytes > 0 {
		key := "database/site.sqlite"
		out.db = parts[key]
		if out.db == nil || int64(out.db.UncompressedSize64) != out.site.DBBytes || verifyPart(out.db, plan.DBHash) != nil {
			return out, ErrUnsafe
		}
		data, e := out.db.Open()
		if e != nil {
			return out, ErrUnsafe
		}
		check, e := sqlite.Execute(ctx, st.root, sqlite.Command{Action: "read"}, data, nil)
		data.Close()
		if e != nil || check.Error != "" || len(check.Tables) == 0 {
			return out, ErrUnsafe
		}
		delete(parts, key)
	} else if plan.DBHash != "" {
		return out, ErrUnsafe
	}
	out.objects = map[string]*zip.File{}
	for p, entry := range out.site.Files {
		if e = ctx.Err(); e != nil {
			return out, e
		}
		key := "files/" + p
		if entry.Folder {
			key += "/"
		}
		part := parts[key]
		if part == nil || int64(part.UncompressedSize64) != entry.Size {
			return out, ErrUnsafe
		}
		if !entry.Folder {
			if verifyPart(part, entry.Digest) != nil {
				return out, ErrUnsafe
			}
			out.objects[entry.Digest] = part
		}
		delete(parts, key)
	}
	if len(parts) != 0 {
		return out, ErrUnsafe
	}
	return out, nil
}

func (st *Store) restoreImage(c *commit, checked image) error {
	for key, part := range checked.objects {
		raw, e := part.Open()
		if e != nil {
			return e
		}
		ref, e := st.keepReader("objects", raw, int64(part.UncompressedSize64))
		raw.Close()
		if e != nil || ref != key {
			return ErrUnsafe
		}
	}
	var src io.Reader
	if checked.db != nil {
		file, e := checked.db.Open()
		if e != nil {
			return e
		}
		defer file.Close()
		src = file
	}
	if e := st.putDatabase(c, &checked.site, src, checked.site.DBBytes); e != nil {
		return e
	}
	return st.saveSite(c, checked.site)
}

func (st *Store) sameBackup(id string, b Backup) (bool, error) {
	if b.Database == 0 {
		return true, nil
	}
	st.mu.RLock()
	raw := st.tip.Settings["database/"+id]
	st.mu.RUnlock()
	var ref string
	if json.Unmarshal(raw, &ref) != nil || !digestPattern.MatchString(ref) {
		return false, ErrUnsafe
	}
	file, e := st.openBlob("private", b.Ref, b.Size)
	if e != nil {
		return false, e
	}
	defer file.Close()
	reader, e := zip.NewReader(file, b.Size)
	if e != nil {
		return false, e
	}
	for _, p := range reader.File {
		if p.Name != "manifest.json" {
			continue
		}
		body, e := p.Open()
		if e != nil {
			return false, e
		}
		defer body.Close()
		var m manifest
		if json.NewDecoder(io.LimitReader(body, 4<<20)).Decode(&m) != nil {
			return false, ErrUnsafe
		}
		return m.Site.ID == id && m.Site.Version == b.Version && m.DBHash == ref, nil
	}
	return false, ErrUnsafe
}
func (st *Store) ArchiveChange(ctx context.Context, head, id string, x BackupAction) (Backups, error) {
	return st.archiveChange(ctx, head, id, x, "owner")
}
func (st *Store) archiveChange(ctx context.Context, head, id string, x BackupAction, actor string) (Backups, error) {
	if !ValidSiteID(id) {
		return Backups{}, ErrBad
	}
	if !st.archiving.TryLock() {
		return Backups{}, ErrConflict
	}
	defer st.archiving.Unlock()
	list, e := st.Backups(id)
	if e != nil {
		return Backups{}, e
	}
	if list.Head != head {
		return Backups{}, ErrConflict
	}
	if (x.Action == "restore" || x.Action == "forget") && x.Confirm != id {
		return Backups{}, invalid("请输入网站标识确认")
	}
	index := slices.IndexFunc(list.Records, func(b Backup) bool { return b.Ref == x.Ref })
	var archive *stage
	var file *os.File
	var size int64
	var checked image
	switch x.Action {
	case "create":
		if len(list.Records) >= 24 {
			return Backups{}, invalid("每站最多保留 24 条索引")
		}
		archive, e = st.stage("private")
		if e != nil {
			return Backups{}, e
		}
		defer archive.discard()
		file = archive.file
		if e = st.archive(ctx, head, id, file); e != nil {
			return Backups{}, e
		}
		x.Ref, size, e = archive.fingerprint()
		if e != nil {
			return Backups{}, e
		}
		if slices.ContainsFunc(list.Records, func(r Backup) bool { return r.Ref == x.Ref }) {
			return Backups{}, invalid("本版本已有备份")
		}
	case "restore", "verify":
		if index < 0 {
			return Backups{}, ErrMissing
		}
		file, size, e = st.Export(id, x.Ref)
		if e != nil {
			return Backups{}, e
		}
		defer file.Close()
	case "forget":
		if index < 0 {
			return Backups{}, ErrMissing
		}
	default:
		return Backups{}, ErrBad
	}
	if file != nil {
		checked, e = st.inspectArchive(ctx, id, file, size)
		if e != nil {
			return Backups{}, e
		}
	}
	next, e := st.event(head, actor, "backup."+x.Action, id, func(c *commit) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		now := time.Now().Unix()
		switch x.Action {
		case "create":
			if e := archive.finish(x.Ref, size); e != nil {
				return e
			}
			entry := Backup{Ref: x.Ref, Version: checked.site.Version, At: now, Checked: now, Size: size, Database: checked.site.DBBytes, Files: len(checked.site.Files)}
			list.Records = append([]Backup{entry}, list.Records...)
		case "restore":
			routing, e := routing(*c, id)
			if e != nil {
				return e
			}
			if !routing.Active.Static() {
				return invalid("恢复本地文件前，请先切回静态网站")
			}
			if e := st.restoreImage(c, checked); e != nil {
				return e
			}
			list.Records[index].Checked = now
		case "verify":
			list.Records[index].Checked = now
		case "forget":
			// Unlist only. The immutable history can still refer to this
			// shared private blob; retention is not part of this operation.
			list.Records = slices.Delete(list.Records, index, index+1)
		}
		key := "backups/" + id
		raw, e := json.Marshal(list.Records)
		if e != nil {
			return e
		}
		c.Settings[key] = raw
		return nil
	})
	if e != nil {
		return Backups{}, e
	}
	list.Head = next
	return list, nil
}
