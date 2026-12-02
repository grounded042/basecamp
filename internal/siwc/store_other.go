//go:build !darwin

package siwc

import "errors"

func openStore(string) (sessionStore, error) {
	return nil, errors.New("standing subscription sessions require macOS Keychain")
}
