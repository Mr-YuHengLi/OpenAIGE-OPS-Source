package panel

import (
	"io"
	"net/http"
	"openaige.dev/ops/internal/state"
	"strconv"
)

func (h *Handler) backups(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if r.Method == "GET" {
		view, e := h.store.Backups(id)
		result(w, view, e)
		return
	}
	var x state.BackupAction
	if !decode(w, r, &x, 2048) {
		return
	}
	view, e := h.store.ArchiveChange(r.Context(), r.Header.Get("If-Match"), id, x)
	result(w, view, e)
}
func (h *Handler) download(w http.ResponseWriter, r *http.Request) {
	id, ref := r.PathValue("id"), r.PathValue("ref")
	b, size, e := h.store.Export(id, ref)
	if e != nil {
		result(w, nil, e)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", "attachment; filename="+id+"-"+ref[:10]+".zip")
	defer b.Close()
	io.Copy(w, b)
}
