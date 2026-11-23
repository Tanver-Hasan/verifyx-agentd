//go:build windows

package diag

import (
	"fmt"
	"syscall"
	"unsafe"
)

// kernel32 and ntdll lazy procs, in the repository's style (no cgo, no
// golang.org/x/sys).
var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64       = kernel32.NewProc("GetTickCount64")
	procGetDiskFreeSpaceExW  = kernel32.NewProc("GetDiskFreeSpaceExW")
	procRtlGetVersion        = syscall.NewLazyDLL("ntdll.dll").NewProc("RtlGetVersion")
)

// osVersion reads the product name and release from the registry
// (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion) and the build from
// RtlGetVersion, which is not subject to the compatibility shim.
func osVersion() (string, string) {
	version := unavailable
	name := regString(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "ProductName")
	display := regString(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "DisplayVersion")
	if name != "" {
		version = name
		if display != "" {
			version += " " + display
		}
	}
	kernel := unavailable
	// RTL_OSVERSIONINFOW: size, major, minor, build, platform, 128 WCHARs.
	var info struct {
		size, major, minor, build, platform uint32
		csd                                 [128]uint16
	}
	info.size = uint32(unsafe.Sizeof(info))
	if err := procRtlGetVersion.Find(); err == nil {
		if r, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
			kernel = fmt.Sprintf("%d.%d.%d", info.major, info.minor, info.build)
		}
	}
	return version, kernel
}

func regString(path, value string) string {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	var key syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, p, 0, syscall.KEY_READ, &key) != nil {
		return ""
	}
	defer syscall.RegCloseKey(key)
	v, err := syscall.UTF16PtrFromString(value)
	if err != nil {
		return ""
	}
	var typ, n uint32
	buf := make([]uint16, 256)
	n = uint32(len(buf) * 2)
	if syscall.RegQueryValueEx(key, v, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &n) != nil || typ != syscall.REG_SZ {
		return ""
	}
	return syscall.UTF16ToString(buf[:n/2])
}

func memoryMB() (*uint64, *uint64) {
	// MEMORYSTATUSEX.
	var m struct {
		length, load                         uint32
		total, avail, totalPage, availPage   uint64
		totalVirtual, availVirtual, extended uint64
	}
	m.length = uint32(unsafe.Sizeof(m))
	if err := procGlobalMemoryStatusEx.Find(); err != nil {
		return nil, nil
	}
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r == 0 {
		return nil, nil
	}
	return u64(m.total / (1 << 20)), u64(m.avail / (1 << 20))
}

func systemUptime() *int64 {
	if err := procGetTickCount64.Find(); err != nil {
		return nil
	}
	r, _, _ := procGetTickCount64.Call()
	return i64(int64(r / 1000))
}

// elevated reports whether this process's token is elevated
// (TokenElevation, information class 20).
func elevated() string {
	p, err := syscall.GetCurrentProcess()
	if err != nil {
		return unavailable
	}
	var tok syscall.Token
	if syscall.OpenProcessToken(p, syscall.TOKEN_QUERY, &tok) != nil {
		return unavailable
	}
	defer tok.Close()
	var e uint32
	var n uint32
	if syscall.GetTokenInformation(tok, 20, (*byte)(unsafe.Pointer(&e)), uint32(unsafe.Sizeof(e)), &n) != nil {
		return unavailable
	}
	if e != 0 {
		return "yes"
	}
	return "no"
}

func freeDiskMB(dir string) *uint64 {
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil || procGetDiskFreeSpaceExW.Find() != nil {
		return nil
	}
	var free, total, totalFree uint64
	r, _, _ := procGetDiskFreeSpaceExW.Call(uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&free)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&totalFree)))
	if r == 0 {
		return nil
	}
	return u64(free / (1 << 20))
}
