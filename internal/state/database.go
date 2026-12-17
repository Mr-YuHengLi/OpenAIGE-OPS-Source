package state

import (
	"context"
	"encoding/json"
	"io"
	"openaige.dev/ops/internal/sqlite"
	"os"
)

type DataView struct {
	sqlite.View
	Head, ID string
	Size     int64
}

func (st *Store) database(c commit, site Site) (*os.File, error) {
	entry, ok := c.Settings["database/"+site.ID]
	if !ok && site.DBBytes == 0 {
		return nil, nil
	}
	var ref string
	if !ok || site.DBBytes < 100 || site.DBBytes > sqlite.MaxBytes || json.Unmarshal(entry, &ref) != nil {
		return nil, ErrUnsafe
	}
	f, e := st.openBlob("private", ref, site.DBBytes)
	if e != nil {
		return nil, e
	}
	var header [16]byte
	if _, e = f.ReadAt(header[:], 0); e != nil || string(header[:]) != "SQLite format 3\x00" {
		f.Close()
		return nil, ErrUnsafe
	}
	return f, nil
}
func (st *Store) putDatabase(c *commit, s *Site, src io.Reader, size int64) error {
	if size < 0 || size > sqlite.MaxBytes {
		return invalid("数据库超过单库操作上限")
	}
	s.DBBytes = size
	if e := s.check(); e != nil {
		return e
	}
	key := "database/" + s.ID
	if size == 0 {
		delete(c.Settings, key)
		return nil
	}
	ref, e := st.keepReader("private", src, size)
	if e != nil {
		return e
	}
	c.Settings[key], e = json.Marshal(ref)
	return e
}
func (st *Store) Table(ctx context.Context, head, id string, command sqlite.Command) (DataView, error) {
	if !ValidSiteID(id) {
		return DataView{}, ErrBad
	}
	write := command.Action != "read"
	switch command.Action {
	case "read", "insert", "update", "delete", "drop", "create":
	default:
		return DataView{}, ErrBad
	}
	st.mu.RLock()
	if st.stopped {
		st.mu.RUnlock()
		return DataView{}, ErrUnsafe
	}
	if write && head != st.head {
		st.mu.RUnlock()
		return DataView{}, ErrConflict
	}
	current := st.head
	s, e := st.site(st.tip, id)
	if e != nil {
		st.mu.RUnlock()
		return DataView{}, e
	}
	db, e := st.database(st.tip, s)
	st.mu.RUnlock()
	if e != nil {
		return DataView{}, e
	}
	var src io.Reader
	if db != nil {
		defer db.Close()
		src = db
	}
	record, e := sqlite.Execute(ctx, st.root, command, src, func(f *os.File, size int64) error {
		if !write {
			return ErrDenied
		}
		var e error
		current, e = st.event(current, "owner", "db."+command.Action, id, func(c *commit) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e := st.putDatabase(c, &s, f, size); e != nil {
				return e
			}
			return st.saveSite(c, s)
		})
		return e
	})
	if e != nil {
		return DataView{}, e
	}
	switch record.Error {
	case "":
	case "name":
		return DataView{}, invalid("名称以英文字母开头，最多 40 位，只支持字母、数字和下划线")
	case "exists":
		return DataView{}, invalid("表或列名重复，请另选名称")
	case "missing":
		return DataView{}, ErrMissing
	case "number":
		return DataView{}, invalid("请按列类型填写数字")
	case "fields":
		return DataView{}, invalid("请检查字段、列类型或单元格长度")
	case "capacity":
		return DataView{}, invalid("当前支持最多 32 张表、32 MiB 数据库")
	case "confirm":
		return DataView{}, invalid("确认内容不匹配")
	case "integrity":
		return DataView{}, ErrUnsafe
	default:
		return DataView{}, invalid("未执行数据库操作；请核对输入或容量")
	}
	return DataView{View: record.View, Head: current, ID: id, Size: s.DBBytes}, nil
}
