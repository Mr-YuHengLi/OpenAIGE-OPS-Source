package panel

import (
	"context"
	"log"
	"net"
	"net/http"
	"time"

	"openaige.dev/ops/internal/state"
)

// Check the actual isolated serving path, not DNS, redirects or an arbitrary URL.
func (h *Handler) checkWebsite(ctx context.Context, id, path string) bool {
	if !state.ValidSiteID(id) || path != "/" {
		return false
	}
	target := net.JoinHostPort("127.0.0.1", h.PreviewPort)
	r, e := http.NewRequestWithContext(ctx, "GET", "http://"+target+path, nil)
	if e != nil {
		return false
	}
	r.Host = id + ".localhost:" + h.PreviewPort
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := client.Do(r)
	if e != nil {
		return false
	}
	defer resp.Body.Close()
	prefix := make([]byte, 1)
	n, _ := resp.Body.Read(prefix)
	return resp.StatusCode == 200 && n == 1
}
func (h *Handler) schedule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if r.Method == "GET" {
		plan, e := h.scheduler.Plan(id)
		result(w, plan, e)
		return
	}
	head := r.Header.Get("If-Match")
	var x struct {
		Action         string
		Backup, Health *state.Daily
	}
	if !decode(w, r, &x, 2048) {
		return
	}
	switch x.Action {
	case "edit":
		if x.Backup == nil || x.Health == nil {
			problem(w, 422, "请核对两个执行时间")
			return
		}
		hash, e := h.scheduler.Set(head, id, state.Setting{Backup: *x.Backup, Health: *x.Health})
		result(w, map[string]string{"Head": hash}, e)
	case "health":
		if e := h.scheduler.CheckNow(r.Context(), head, id); e != nil {
			result(w, nil, e)
			return
		}
		plan, e := h.scheduler.Plan(id)
		result(w, plan, e)
	default:
		problem(w, 400, "未知任务")
	}
}
func (h *Handler) DailyTasks(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		if e := h.scheduler.Tick(ctx); e != nil && ctx.Err() == nil {
			log.Print("schedule: waiting for an unambiguous local result")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
