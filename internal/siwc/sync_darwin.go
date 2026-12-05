//go:build darwin

package siwc

import (
	"os"
	"syscall"
)

func syncFile(f *os.File) error {
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_FULLFSYNC, 0)
	if errno == 0 {
		return nil
	}
	if errno == syscall.ENOTSUP || errno == syscall.EINVAL {
		return f.Sync()
	}
	return errno
}
