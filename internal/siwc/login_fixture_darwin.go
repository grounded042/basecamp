//go:build keychainfixture

package siwc

import (
	"crypto/rand"
	"errors"
	"fmt"
)

func ProbeLoginFixture(path, service string, update bool) (err error) {
	store, err := openNamedStore(path, service, "synthetic")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.close()) }()
	record, err := store.read()
	if err != nil {
		return fmt.Errorf("read synthetic token: %w", err)
	}
	if len(record) == 0 {
		return ErrSessionMissing
	}
	if !update {
		return nil
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	replacement := fmt.Appendf(nil, "synthetic-%x", nonce)
	if err := store.write(replacement); err != nil {
		return fmt.Errorf("update synthetic token: %w", err)
	}
	got, err := store.read()
	if err != nil || string(got) != string(replacement) {
		return errors.Join(errors.New("synthetic token readback failed"), err)
	}
	return nil
}
