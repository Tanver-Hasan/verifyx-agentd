//go:build !linux && !windows

package diag

func osVersion() (string, string)  { return unavailable, unavailable }
func memoryMB() (*uint64, *uint64) { return nil, nil }
func systemUptime() *int64         { return nil }
func elevated() string             { return unavailable }
func freeDiskMB(string) *uint64    { return nil }
