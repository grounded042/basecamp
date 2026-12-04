package siwc

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"github.com/grounded042/basecamp/internal/execution"

	cf "github.com/tmc/apple/corefoundation"
	"github.com/tmc/apple/security"
)

const (
	service = "dev.basecamp.siwc"
	account = "subscription"
)

var storeInteraction sync.Mutex

// Only the host process reads this item. File-based Keychain uses the item's
// ACL and the current login session. A locked store must fail without a prompt.
func openStore(path string) (sessionStore, error) {
	return openNamedStore(path, service, account)
}

func openNamedStore(path, service, account string) (sessionStore, error) {
	storeInteraction.Lock()
	runtime.LockOSThread()
	var allowed bool
	if status := security.SecKeychainGetUserInteractionAllowed(&allowed); status != 0 {
		runtime.UnlockOSThread()
		storeInteraction.Unlock()
		return nil, keychainError(status)
	}
	if status := security.SecKeychainSetUserInteractionAllowed(false); status != 0 {
		runtime.UnlockOSThread()
		storeInteraction.Unlock()
		return nil, keychainError(status)
	}
	s := &keychainStore{allowed: allowed, service: service, account: account}
	if status := security.SecKeychainOpen(path, &s.chain); status != 0 {
		return nil, errors.Join(keychainError(status), s.close())
	}
	var state security.SecKeychainStatus
	if status := security.SecKeychainGetStatus(s.chain, &state); status != 0 {
		return nil, errors.Join(keychainError(status), s.close())
	}
	const required = security.SecKeychainStatus(security.KSecUnlockStateStatus | security.KSecReadPermStatus | security.KSecWritePermStatus)
	if state&required != required {
		return nil, errors.Join(errors.New("subscription Keychain is locked or is unavailable for read and write"), s.close())
	}
	return s, nil
}

type keychainStore struct {
	chain            security.SecKeychainRef
	allowed          bool
	service, account string
}

func (s *keychainStore) close() error {
	defer storeInteraction.Unlock()
	defer runtime.UnlockOSThread()
	if s.chain != 0 {
		cf.CFRelease(asRef(s.chain))
	}
	if status := security.SecKeychainSetUserInteractionAllowed(s.allowed); status != 0 {
		return keychainError(status)
	}
	return nil
}

func (s *keychainStore) read() ([]byte, error) {
	var size uint32
	var data unsafe.Pointer
	status := security.SecKeychainFindGenericPassword(asRef(s.chain), uint32(len(s.service)), s.service,
		uint32(len(s.account)), s.account, &size, unsafe.Pointer(&data), nil)
	if status == int32(security.ErrSecItemNotFound) {
		return nil, nil
	}
	if status != 0 {
		return nil, keychainError(status)
	}
	defer security.SecKeychainItemFreeContent(nil, data)
	if size == 0 || size > maxRecord || data == nil {
		return nil, errors.New("invalid stored subscription record")
	}
	return append([]byte(nil), unsafe.Slice((*byte)(data), size)...), nil
}

func (s *keychainStore) write(data []byte) error {
	item, status := s.item()
	switch status {
	case int32(security.ErrSecItemNotFound):
		status = security.SecKeychainAddGenericPassword(s.chain, uint32(len(s.service)), s.service,
			uint32(len(s.account)), s.account, uint32(len(data)), unsafe.Pointer(&data[0]), nil)
	case 0:
		defer cf.CFRelease(asRef(item))
		status = security.SecKeychainItemModifyAttributesAndData(item, nil, uint32(len(data)), unsafe.Pointer(&data[0]))
	}
	if status != 0 {
		return keychainError(status)
	}
	return nil
}

func (s *keychainStore) remove() error {
	item, status := s.item()
	if status == 0 {
		defer cf.CFRelease(asRef(item))
		status = security.SecKeychainItemDelete(item)
	}
	if status == 0 || status == int32(security.ErrSecItemNotFound) {
		return nil
	}
	return keychainError(status)
}

func (s *keychainStore) item() (security.SecKeychainItemRef, int32) {
	var item security.SecKeychainItemRef
	status := security.SecKeychainFindGenericPassword(asRef(s.chain), uint32(len(s.service)), s.service,
		uint32(len(s.account)), s.account, nil, nil, &item)
	return item, status
}

func asRef[T ~uintptr](value T) cf.CFTypeRef {
	return *(*cf.CFTypeRef)(unsafe.Pointer(&value))
}

func keychainError(status int32) error {
	return fmt.Errorf("subscription Keychain refused access: %w", execution.OSStatus(status))
}
