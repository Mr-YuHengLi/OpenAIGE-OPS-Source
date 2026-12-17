package panel

import (
	"net/http"
	"openaige.dev/ops/internal/platform"
	"openaige.dev/ops/internal/state"
)

func (h *Handler) EnableRegistry(routes platform.Registry) { h.routes = routes }

func (h *Handler) route(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !state.ValidSiteID(id) {
		problem(w, 400, "网站标识无效")
		return
	}
	view, e := h.store.Routes(id)
	if e != nil {
		result(w, nil, e)
		return
	}
	if r.Method == "GET" {
		view.Options = h.routes.Options(id)
		if view.Active.Static() {
			view.Ready = true
		} else if current, ok := h.routes.Match(id, view.Active); ok {
			view.Ready = current.Ready(r.Context())
		}
		reply(w, 200, view)
		return
	}
	var change struct {
		To              state.Destination
		Confirm, Action string
	}
	if !decode(w, r, &change, 1024) {
		return
	}
	if r.Header.Get("If-Match") != view.Head {
		result(w, nil, state.ErrConflict)
		return
	}
	if change.Confirm != id || change.Action != "switch" || !change.To.Valid() {
		problem(w, 422, "请核对网站标识和运行方式")
		return
	}
	if !change.To.Static() {
		peer, ok := h.routes.Match(id, change.To)
		if !ok {
			result(w, nil, state.ErrDenied)
			return
		}
		if !peer.Ready(r.Context()) {
			problem(w, 503, "未确认本站服务就绪，保留原有运行方式")
			return
		}
	}
	key, e := h.store.Switch(view.Head, id, change.To)
	result(w, map[string]string{"Head": key}, e)
}
