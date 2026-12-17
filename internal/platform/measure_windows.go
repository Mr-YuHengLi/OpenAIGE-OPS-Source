package platform

import (
	"golang.org/x/sys/windows"
	"time"
	"unsafe"
)

// Native developer canary counters. Linux load averages do not exist on Windows.
var kernel = windows.NewLazySystemDLL("kernel32.dll")
var cpuTimes = kernel.NewProc("GetSystemTimes")
var memoryStatus = kernel.NewProc("GlobalMemoryStatusEx")

func sampleFast(p *Point) counters {
	p.Uptime = uint64(windows.DurationSinceBoot() / time.Second)
	var v counters
	var idle, kernelTime, userTime uint64
	if ok, _, _ := cpuTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernelTime)), uintptr(unsafe.Pointer(&userTime))); ok != 0 {
		v.total = kernelTime + userTime
		v.busy = v.total - idle
		v.cpuOK = true
	}
	var memory struct {
		Length, Load                                                            uint32
		Physical, Available, PageFile, FreePage, Virtual, FreeVirtual, Extended uint64
	}
	memory.Length = uint32(unsafe.Sizeof(memory))
	if ok, _, _ := memoryStatus.Call(uintptr(unsafe.Pointer(&memory))); ok != 0 {
		p.MemoryTotal = memory.Physical
		p.MemoryUsed = memory.Physical - memory.Available
	}
	var table *windows.MibIfTable2
	if windows.GetIfTable2Ex(0, &table) == nil && table != nil {
		defer windows.FreeMibTable(unsafe.Pointer(table))
		for _, row := range unsafe.Slice(&table.Table[0], table.NumEntries) {
			if row.Type != windows.IF_TYPE_SOFTWARE_LOOPBACK && row.OperStatus == 1 {
				v.netOK = true
				v.rx += row.InOctets
				v.tx += row.OutOctets
			}
		}
	}
	return v
}

func sampleDisk(dir string, p *Volume) {
	if name, err := windows.UTF16PtrFromString(dir); err == nil {
		var free uint64
		if windows.GetDiskFreeSpaceEx(name, &p.DiskAvailable, &p.DiskTotal, &free) == nil {
			p.DiskUsed = p.DiskTotal - free
		}
	}
}
