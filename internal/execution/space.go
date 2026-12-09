package execution

import (
	"errors"
	"os"
	"syscall"
)

// StateReserve is the maximum control snapshot size. Leave room for the
// daemon to atomically write that snapshot while artifacts are being staged.
const StateReserve = 64 << 20

type WorkFile struct{ File *os.File }

func (f WorkFile) Seek(offset int64, whence int) (int64, error) {
	return f.File.Seek(offset, whence)
}

func (f WorkFile) Write(p []byte) (int, error) {
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.File.Fd()), &fs); err != nil {
		return 0, err
	}
	if int64(fs.Bavail)*int64(fs.Bsize) < StateReserve+int64(len(p)) {
		return 0, errors.New("insufficient disk space while reserving room for control state")
	}
	return f.File.Write(p)
}
