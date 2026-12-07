//go:build !darwin

package tart

import (
	"errors"
	"os"
)

func readVolume(*os.File) (string, string, uint64, error) {
	return "", "", 0, errors.New("external Tart storage requires macOS")
}
