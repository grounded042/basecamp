//go:build darwin

package secretstore

import (
	"os"
	"syscall"
)

// SyncFile flushes file or directory metadata and data to stable storage using F_FULLFSYNC on macOS.
func SyncFile(f *os.File) error {
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_FULLFSYNC, 0)
	if errno == 0 {
		return nil
	}
	if errno == syscall.ENOTSUP || errno == syscall.EINVAL {
		return f.Sync()
	}
	return errno
}
