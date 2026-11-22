//go:build windows

package supervisor

import (
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const synchronize = 0x00100000

// processGone reports whether pid has exited within d.
func processGone(pid int, d time.Duration) bool {
	h, err := syscall.OpenProcess(synchronize, false, uint32(pid))
	if err != nil {
		return true // no such process
	}
	defer syscall.CloseHandle(h)
	ev, _ := syscall.WaitForSingleObject(h, uint32(d/time.Millisecond))
	return ev == syscall.WAIT_OBJECT_0
}

func killProcess(pid int) {
	if h, err := syscall.OpenProcess(processTerminate, false, uint32(pid)); err == nil {
		_ = syscall.TerminateProcess(h, 1)
		_ = syscall.CloseHandle(h)
	}
}

// The structures passed to SetInformationJobObject must match winnt.h
// exactly (amd64: JOBOBJECT_BASIC_LIMIT_INFORMATION is 64 bytes,
// IO_COUNTERS 48, JOBOBJECT_EXTENDED_LIMIT_INFORMATION 144).
func TestJobObjectLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout values below are for 64-bit Windows")
	}
	var b jobBasicLimitInformation
	var e jobExtendedLimitInformation
	checks := []struct {
		name      string
		got, want uintptr
	}{
		{"sizeof basic", unsafe.Sizeof(b), 64},
		{"LimitFlags", unsafe.Offsetof(b.LimitFlags), 16},
		{"MinimumWorkingSetSize", unsafe.Offsetof(b.MinimumWorkingSetSize), 24},
		{"MaximumWorkingSetSize", unsafe.Offsetof(b.MaximumWorkingSetSize), 32},
		{"ActiveProcessLimit", unsafe.Offsetof(b.ActiveProcessLimit), 40},
		{"Affinity", unsafe.Offsetof(b.Affinity), 48},
		{"PriorityClass", unsafe.Offsetof(b.PriorityClass), 56},
		{"SchedulingClass", unsafe.Offsetof(b.SchedulingClass), 60},
		{"sizeof io", unsafe.Sizeof(ioCounters{}), 48},
		{"IoInfo", unsafe.Offsetof(e.IoInfo), 64},
		{"ProcessMemoryLimit", unsafe.Offsetof(e.ProcessMemoryLimit), 112},
		{"PeakJobMemoryUsed", unsafe.Offsetof(e.PeakJobMemoryUsed), 136},
		{"sizeof extended", unsafe.Sizeof(e), 144},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
	if _, err := killOnCloseJob(); err != nil {
		t.Fatalf("creating the job: %v", err)
	}
}
