package panel

import (
	"errors"
	"net/http"
	"openaige.dev/ops/internal/sqlite"
	"strconv"
)

func (h *Handler) database(w http.ResponseWriter, r *http.Request) {
	var op sqlite.Command
	if r.Method == "POST" {
		if !decode(w, r, &op, 96<<10) {
			return
		}
		if op.Action == "read" {
			problem(w, 400, "读取请使用查询入口")
			return
		}
	} else {
		op.Action = "read"
		op.Table = r.URL.Query().Get("table")
		if raw := r.URL.Query().Get("offset"); raw != "" {
			n, e := strconv.Atoi(raw)
			if e != nil || n < 0 || n%20 != 0 {
				problem(w, 422, "页码无效")
				return
			}
			op.Offset = n
		}
	}
	v, e := h.store.Table(r.Context(), r.Header.Get("If-Match"), r.PathValue("id"), op)
	if errors.Is(e, sqlite.ErrWorker) {
		problem(w, 503, "SQLite 执行器不可用，请检查 Python 3.9+ 和 SQLite 3.31+")
		return
	}
	result(w, v, e)
}
