//go:build windows

package supervisor

import (
	"errors"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

// On Windows cloudflared is placed in a Job Object created with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. The agent holds the only handle to the
// job (not inheritable) and never closes it, so when the agent process ends
// for any reason, including TerminateProcess (Stop-Process -Force, Task
// Manager), the kernel closes the handle and kills every process in the job.
//
// The calls go through kernel32 lazy procs from the standard syscall
// package. Struct layouts follow winnt.h; jobobject_windows_test.go checks
// the sizes and offsets for amd64.
//
// cloudflared is assigned to the job right after it starts, so it runs
// unassigned for a moment; it does not start child processes, so nothing
// can escape the job in that window.

var (
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW         = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
)

const (
	jobObjectExtendedLimitInformation = 9      // JOBOBJECTINFOCLASS
	jobObjectLimitKillOnJobClose      = 0x2000 // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	processSetQuota                   = 0x0100 // PROCESS_SET_QUOTA
	processTerminate                  = 0x0001 // PROCESS_TERMINATE
)

// jobBasicLimitInformation is JOBOBJECT_BASIC_LIMIT_INFORMATION.
type jobBasicLimitInformation struct {
	PerProcessUserTimeLimit int64 // LARGE_INTEGER
	PerJobUserTimeLimit     int64 // LARGE_INTEGER
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr // SIZE_T
	MaximumWorkingSetSize   uintptr // SIZE_T
	ActiveProcessLimit      uint32
	Affinity                uintptr // ULONG_PTR
	PriorityClass           uint32
	SchedulingClass         uint32
}

// ioCounters is IO_COUNTERS.
type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

// jobExtendedLimitInformation is JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
type jobExtendedLimitInformation struct {
	BasicLimitInformation jobBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr // SIZE_T
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

var (
	jobOnce sync.Once
	job     syscall.Handle
	jobErr  error
)

// killOnCloseJob returns the process-wide job, creating it once. The handle
// is deliberately never closed.
func killOnCloseJob() (syscall.Handle, error) {
	jobOnce.Do(func() {
		h, _, err := procCreateJobObjectW.Call(0, 0)
		if h == 0 {
			jobErr = err
			return
		}
		info := jobExtendedLimitInformation{}
		info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
		r, _, err := procSetInformationJobObject.Call(h, jobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
		if r == 0 {
			_ = syscall.CloseHandle(syscall.Handle(h))
			jobErr = err
			return
		}
		job = syscall.Handle(h)
	})
	return job, jobErr
}

// configureChild has nothing to set before start on Windows.
func configureChild(*exec.Cmd) {}

// attachChild assigns the started child to the kill-on-close job.
func attachChild(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return errors.New("process not started")
	}
	j, err := killOnCloseJob()
	if err != nil {
		return err
	}
	ph, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(cmd.Process.Pid))
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(ph)
	if r, _, err := procAssignProcessToJobObject.Call(uintptr(j), uintptr(ph)); r == 0 {
		return err
	}
	return nil
}

const orphanProtection = "job_object"
