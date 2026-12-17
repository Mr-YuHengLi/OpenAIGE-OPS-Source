package state

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"sync"
	"time"
)

var clockText = regexp.MustCompile("^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")
var china = time.FixedZone("UTC+08", 8*3600)

type Daily struct {
	At      string
	Enabled bool
}
type Job struct {
	Daily
	Kind                    string
	Origin                  string // "local" or a retained, non-executable legacy reference
	Next, Started, Finished int64
	Result                  string
	Ref                     string
	Run                     string
}
type Plan struct {
	Head, ID string
	Jobs     []Job
}
type Setting struct{ Backup, Health Daily }
type Scheduler struct {
	Store *Store
	Clock func() time.Time
	Probe func(context.Context, string, string) bool
	run   sync.Mutex
}

func (q *Scheduler) now() time.Time {
	if q.Clock != nil {
		return q.Clock().In(china)
	}
	return time.Now().In(china)
}
func nextAt(now time.Time, at string) int64 {
	parsed, _ := time.ParseInLocation("15:04", at, china)
	d := now.In(china)
	when := time.Date(d.Year(), d.Month(), d.Day(), parsed.Hour(), parsed.Minute(), 0, 0, china)
	if !when.After(d) {
		when = when.AddDate(0, 0, 1)
	}
	return when.Unix()
}
func jobs(c commit, id string) ([]Job, error) {
	if _, ok := c.Sites[id]; !ok {
		return nil, ErrMissing
	}
	list := []Job{
		{Kind: "backup", Origin: "local", Daily: Daily{At: "03:20"}},
		{Kind: "health", Origin: "local", Daily: Daily{At: "07:00"}},
	}
	if raw, ok := c.Settings["schedule/"+id]; ok {
		if json.Unmarshal(raw, &list) != nil || len(list) != 2 || list[0].Kind != "backup" || list[1].Kind != "health" {
			return nil, ErrUnsafe
		}
		for _, j := range list {
			if !clockText.MatchString(j.At) || (j.Origin != "local" && j.Origin != "legacy") || j.Origin == "legacy" && (!digestPattern.MatchString(j.Ref) || j.Next != 0) || j.Enabled && j.Origin == "local" && j.Next <= 0 {
				return nil, ErrUnsafe
			}
		}
	}
	return list, nil
}
func storeJobs(c *commit, id string, list []Job) error {
	buf, e := json.Marshal(list)
	if e != nil {
		return e
	}
	c.Settings["schedule/"+id] = buf
	return nil
}
func (q *Scheduler) Plan(id string) (Plan, error) {
	s := q.Store
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stopped {
		return Plan{}, ErrUnsafe
	}
	list, e := jobs(s.tip, id)
	return Plan{Head: s.head, ID: id, Jobs: list}, e
}
func (q *Scheduler) Set(head, id string, config Setting) (string, error) {
	now := q.now()
	return q.Store.event(head, "owner", "schedule.edit", id, func(c *commit) error {
		list, e := jobs(*c, id)
		if e != nil {
			return e
		}
		for i, item := range []Daily{config.Backup, config.Health} {
			if !clockText.MatchString(item.At) {
				return invalid("请输入 24 小时制时间")
			}
			row := &list[i]
			if item == row.Daily {
				continue
			}
			if row.Origin != "local" {
				return invalid("原任务仍由旧面板负责，不能重复接管")
			}
			if row.Run != "" {
				return ErrConflict
			}
			row.Daily = item
			row.Next = 0
			if row.Enabled {
				row.Next = nextAt(now, item.At)
			}
		}
		return storeJobs(c, id, list)
	})
}
func (q *Scheduler) claim(plan Plan, i int, manual bool) (string, string, error) {
	now, run := q.now(), nonce()
	actor := "schedule"
	if manual {
		actor = "owner"
	}
	key, e := q.Store.event(plan.Head, actor, plan.Jobs[i].Kind+".start", plan.ID, func(c *commit) error {
		list, e := jobs(*c, plan.ID)
		if e != nil {
			return e
		}
		job := &list[i]
		if job.Origin != "local" || job.Run != "" || !manual && (!job.Enabled || job.Next > now.Unix()) {
			return ErrConflict
		}
		job.Run = run
		job.Result = "running"
		job.Started = now.Unix()
		job.Finished = 0
		if !manual || job.Enabled && job.Next <= job.Started {
			job.Next = nextAt(now, job.At)
		}
		return storeJobs(c, plan.ID, list)
	})
	return key, run, e
}
func (q *Scheduler) finish(id string, i int, run, status string) error {
	// Retries only reattach a receipt to its exact current claim, never repeat the operation.
	for attempt := 0; attempt < 3; attempt++ {
		view, e := q.Plan(id)
		if e != nil {
			return e
		}
		if run == "" || view.Jobs[i].Run != run {
			return ErrConflict
		}
		_, e = q.Store.event(view.Head, "schedule", view.Jobs[i].Kind+"."+status, id, func(c *commit) error {
			job := &view.Jobs[i]
			job.Result = status
			job.Run = ""
			job.Finished = q.now().Unix()
			return storeJobs(c, id, view.Jobs)
		})
		if e != ErrConflict {
			return e
		}
	}
	return ErrConflict
}
func (q *Scheduler) perform(ctx context.Context, plan Plan, i int, manual bool) error {
	head, run, e := q.claim(plan, i, manual)
	if e != nil {
		return e
	}
	outcome := "failed"
	s := q.Store
	s.mu.RLock()
	site, e := s.site(s.tip, plan.ID)
	s.mu.RUnlock()
	if e == nil {
		timed, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		switch plan.Jobs[i].Kind {
		case "backup":
			copies, err := s.Backups(plan.ID)
			if err == nil && copies.Head == head {
				command := BackupAction{Action: "create"}
				for _, old := range copies.Records {
					if old.Version == site.Version {
						// Compare the archived database digest too; two equal-size writes may share a timestamp.
						same, err := s.sameBackup(plan.ID, old)
						if err != nil {
							command.Action = ""
							break
						}
						if same {
							command = BackupAction{Action: "verify", Ref: old.Ref}
							break
						}
					}
				}
				if command.Action != "" {
					_, err = s.archiveChange(timed, head, plan.ID, command, "schedule")
					if err == nil {
						outcome = "verified"
					}
				}
			}
		case "health":
			if !site.Enabled {
				outcome = "paused"
			} else if q.Probe != nil && q.Probe(timed, plan.ID, "/") {
				outcome = "healthy"
			}
		}
	}
	return q.finish(plan.ID, i, run, outcome)
}
func (q *Scheduler) CheckNow(ctx context.Context, head, id string) error {
	if !q.run.TryLock() {
		return ErrConflict
	}
	defer q.run.Unlock()
	view, e := q.Plan(id)
	if e != nil {
		return e
	}
	if view.Head != head {
		return ErrConflict
	}
	return q.perform(ctx, view, 1, true)
}
func (q *Scheduler) Tick(ctx context.Context) error {
	if !q.run.TryLock() {
		return ErrConflict
	}
	defer q.run.Unlock()
	st := q.Store
	st.mu.RLock()
	ids := make([]string, 0, len(st.tip.Sites))
	for id := range st.tip.Sites {
		if st.tip.Settings["schedule/"+id] != nil {
			ids = append(ids, id)
		}
	}
	st.mu.RUnlock()
	slices.Sort(ids)
	var first error
	for _, id := range ids {
		for i := 0; i < 2; i++ {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			plan, e := q.Plan(id)
			if e != nil {
				if first == nil {
					first = e
				}
				break
			}
			job := plan.Jobs[i]
			if job.Origin != "local" {
				continue
			}
			if job.Run != "" {
				if job.Started <= q.now().Add(-3*time.Minute).Unix() {
					e = q.finish(id, i, job.Run, "interrupted")
				}
			} else if job.Enabled && job.Next <= q.now().Unix() {
				e = q.perform(ctx, plan, i, false)
			}
			if first == nil {
				first = e
			}
		}
	}
	return first
}
