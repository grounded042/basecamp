//go:build !darwin

package siwc

import "os"

func syncFile(f *os.File) error {
	return f.Sync()
}
