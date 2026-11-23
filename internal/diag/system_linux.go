//go:build linux

package diag

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

func osVersion() (string, string) {
	version, kernel := unavailable, unavailable
	if raw, err := readSmall("/etc/os-release"); err == nil {
		for _, line := range strings.Split(raw, "\n") {
			if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				version = strings.Trim(strings.TrimSpace(v), `"'`)
			}
		}
	}
	if raw, err := readSmall("/proc/sys/kernel/osrelease"); err == nil {
		kernel = strings.TrimSpace(raw)
	}
	return version, kernel
}

// memoryMB reads MemTotal and MemAvailable (kB) from /proc/meminfo.
func memoryMB() (*uint64, *uint64) {
	raw, err := readSmall("/proc/meminfo")
	if err != nil {
		return nil, nil
	}
	var total, avail *uint64
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		kb, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = u64(kb / 1024)
		case "MemAvailable:":
			avail = u64(kb / 1024)
		}
	}
	return total, avail
}

func systemUptime() *int64 {
	raw, err := readSmall("/proc/uptime")
	if err != nil {
		return nil
	}
	f := strings.Fields(raw)
	if len(f) == 0 {
		return nil
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return nil
	}
	return i64(int64(v))
}

func elevated() string {
	if os.Geteuid() == 0 {
		return "yes"
	}
	return "no"
}

func freeDiskMB(dir string) *uint64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return nil
	}
	return u64(st.Bavail * uint64(st.Bsize) / (1 << 20))
}
