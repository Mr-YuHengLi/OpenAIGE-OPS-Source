package platform

import (
	"golang.org/x/sys/unix"
	"os"
	"strconv"
	"strings"
)

func read(name string) string {
	b, e := os.ReadFile("/proc/" + name)
	if e != nil {
		return ""
	}
	return string(b)
}
func number(n string) uint64 { v, _ := strconv.ParseUint(n, 10, 64); return v }
func sampleFast(p *Point) counters {
	var v counters
	if f := strings.Fields(read("uptime")); len(f) > 0 {
		t, err := strconv.ParseFloat(f[0], 64)
		if err == nil && t >= 0 {
			p.Uptime = uint64(t)
		}
	}
	if f := strings.Fields(read("loadavg")); len(f) > 0 {
		n, e := strconv.ParseFloat(f[0], 64)
		if e == nil && n >= 0 {
			p.Load = &n
		}
	}
	stat, lines, _ := strings.Cut(read("stat"), "\n")
	// Linux /proc/stat lists one cpuN line per online logical processor.
	// The load and core count are captured in the same shared one-second sample.
	for line := range strings.SplitSeq(lines, "\n") {
		name, _, ok := strings.Cut(line, " ")
		if !ok || !strings.HasPrefix(name, "cpu") {
			continue
		}
		if _, err := strconv.ParseUint(name[3:], 10, 32); err == nil {
			p.Online++
		}
	}
	if f := strings.Fields(stat); len(f) >= 9 && f[0] == "cpu" {
		for _, counter := range f[1:9] {
			v.total += number(counter)
		}
		idle := number(f[4]) + number(f[5])
		if v.total >= idle {
			v.cpuOK = true
			v.busy = v.total - idle
		}
	}
	var total, available uint64
	var hasAvailable bool
	for line := range strings.SplitSeq(read("meminfo"), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = number(f[1]) << 10
		case "MemAvailable:":
			k, err := strconv.ParseUint(f[1], 10, 64)
			available = k << 10
			hasAvailable = err == nil
		}
	}
	if hasAvailable && total >= available && total > 0 {
		p.MemoryTotal = total
		p.MemoryUsed = total - available
	}
	for line := range strings.SplitSeq(read("net/dev"), "\n") {
		name, part, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "lo" {
			continue
		}
		f := strings.Fields(part)
		if len(f) < 9 {
			continue
		}
		v.rx += number(f[0])
		v.tx += number(f[8])
		v.netOK = true
	}
	return v
}

func sampleDisk(dir string, p *Volume) {
	var raw unix.Statfs_t
	if unix.Statfs(dir, &raw) == nil {
		p.DiskRoot = dir == "/"
		bytes := uint64(raw.Bsize)
		p.DiskTotal = raw.Blocks * bytes
		p.DiskUsed = (raw.Blocks - raw.Bfree) * bytes
		p.DiskAvailable = raw.Bavail * bytes
	}
}
