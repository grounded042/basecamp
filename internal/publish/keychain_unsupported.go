//go:build !darwin

package publish

import "errors"

func signWithKeychain(string, [32]byte) ([]byte, error) {
	return nil, errors.New("Keychain signing requires macOS")
}
