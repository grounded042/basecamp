//go:build !darwin

package secretstore

import "os"

// SyncFile flushes file or directory metadata and data to stable storage.
func SyncFile(f *os.File) error {
	return f.Sync()
}
