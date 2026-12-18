// Package platform reads native host counters. Unknown values stay unknown.
package platform

import (
	"math"
	"runtime"
	"slices"
	"sync"
	"time"
)

const (
	fastRate = time.Second
	diskRate = 15 * time.Second
	window   = 60
)

type counters struct {
	busy, total, rx, tx uint64
	cpuOK, netOK        bool
}
type Point struct {
	Time, TimeMS            int64
	Sequence, Uptime        uint64
	CPU, Load, RX, TX       *float64
	Online                   int
	MemoryTotal, MemoryUsed uint64
	Volume
}

type Volume struct {
	DiskAt                             int64
	DiskOK, DiskRoot                   bool
	DiskTotal, DiskUsed, DiskAvailable uint64
}

type History struct {
	OS                                string
	Cores                             int
	NowMS, IntervalMS, DiskIntervalMS int64
	Partial                           bool
	Samples                           []Point
}

// Only run advances the sequence. API and MCP readers never trigger collection.
// Statfs is kept off the hot path and has at most one outstanding call, even if
// the underlying volume stalls. Never turn a failed measurement into fresh data.
type Sampler struct {
	mu       sync.RWMutex
	done     chan struct{}
	once     sync.Once
	series   []Point
	volume   Volume
	previous counters
	latest   time.Time
}

func New(dir string) *Sampler {
	s := &Sampler{done: make(chan struct{}), series: make([]Point, 0, window)}
	s.take()
	go s.run(dir)
	return s
}
func (s *Sampler) Close() { s.once.Do(func() { close(s.done) }) }

func (s *Sampler) run(dir string) {
	fast := time.NewTicker(fastRate)
	slow := time.NewTicker(diskRate)
	defer fast.Stop()
	defer slow.Stop()
	volume := make(chan Volume, 1)
	pending := false
	begin := func() {
		if pending {
			return
		}
		pending = true
		go func() {
			var v Volume
			stamp := time.Now()
			sampleDisk(dir, &v)
			if v.DiskTotal > 0 && v.DiskUsed <= v.DiskTotal && v.DiskAvailable <= v.DiskTotal-v.DiskUsed {
				v.DiskAt = stamp.UnixMilli()
				v.DiskOK = true
			}
			volume <- v
		}()
	}
	begin()
	for {
		select {
		case <-s.done:
			return
		case <-fast.C:
			s.take()
		case <-slow.C:
			begin()
		case v := <-volume:
			pending = false
			s.mu.Lock()
			if v.DiskOK {
				s.volume = v
			} else {
				s.volume.DiskOK = false
			}
			s.series[len(s.series)-1].Volume = s.volume
			s.mu.Unlock()
		}
	}
}
func percent(value float64) *float64 { x := math.Round(value*10) / 10; return &x }
func (s *Sampler) take() {
	now := time.Now()
	p := Point{Time: now.Unix(), TimeMS: now.UnixMilli()}
	values := sampleFast(&p)
	s.mu.Lock()
	defer s.mu.Unlock()
	delta := now.Sub(s.latest).Seconds()
	old := s.previous
	if !s.latest.IsZero() && delta >= 0.5 && delta < 2.5 {
		if values.cpuOK && old.cpuOK && values.busy >= old.busy && values.total > old.total && values.busy-old.busy <= values.total-old.total {
			p.CPU = percent(100 * float64(values.busy-old.busy) / float64(values.total-old.total))
		}
		if values.netOK && old.netOK && values.rx >= old.rx && values.tx >= old.tx {
			p.RX = percent(float64(values.rx-old.rx) / delta)
			p.TX = percent(float64(values.tx-old.tx) / delta)
		}
	}
	p.Volume = s.volume
	p.Sequence = 1
	if n := len(s.series); n != 0 {
		last := s.series[n-1]
		p.Sequence = last.Sequence + 1
		if p.TimeMS <= last.TimeMS || p.TimeMS-last.TimeMS > window*1000 {
			s.series = s.series[:0]
		}
	}
	s.previous = values
	s.latest = now
	if len(s.series) == window {
		s.series = s.series[:copy(s.series, s.series[1:])]
	}
	s.series = append(s.series, p)
}

func (s *Sampler) Snapshot() History { return s.Since(0) }

// Repeat the cursor point so the receiver can reconcile late disk samples; an
// expired cursor (or a different process) results in a complete new window.
func (s *Sampler) Since(cursor int64) History {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h := History{OS: runtime.GOOS, Cores: s.series[len(s.series)-1].Online, NowMS: time.Now().UnixMilli(),
		IntervalMS: fastRate.Milliseconds(), DiskIntervalMS: diskRate.Milliseconds()}
	pts := s.series
	if cursor > 0 {
		for i := len(pts) - 1; i >= 0; i-- {
			if pts[i].TimeMS == cursor {
				h.Partial = true
				pts = pts[i:]
				break
			}
		}
	}
	h.Samples = slices.Clone(pts)
	return h
}
