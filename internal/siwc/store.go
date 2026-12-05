package siwc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/grounded042/basecamp/internal/secretstore"
)

const (
	sessionFileName = "session.json"
	lockFileName    = "session.lock"
	tempPrefix      = ".session-"
	tempSuffix      = ".tmp"
	storeDirPerm    = secretstore.DirPerm
	storeFilePerm   = secretstore.FilePerm
	permMask        = secretstore.PermMask
)

var (
	ErrUnsafeStore = errors.New("standing SIWC credential store path, ownership, or permissions are unsafe")
)

type ownerID struct {
	uid uint32
	gid uint32
}

type storeHooks struct {
	owner        *ownerID
	beforeWrite  func(call int, data []byte) error
	beforeRename func(call int, tmpPath string, data []byte) error
	beforeRemove func() error
}

func wrapStoreErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, secretstore.ErrUnsafe) {
		return fmt.Errorf("%w: %v", ErrUnsafeStore, err)
	}
	return err
}

func checkNoACLFD(fd uintptr) error    { return wrapStoreErr(secretstore.CheckNoACLFD(fd)) }
func checkNoACLPath(path string) error { return wrapStoreErr(secretstore.CheckNoACLPath(path)) }
func syncFile(f *os.File) error        { return secretstore.SyncFile(f) }

func currentOwner() (ownerID, error) {
	o, err := secretstore.CurrentOwner()
	if err != nil {
		return ownerID{}, wrapStoreErr(err)
	}
	return ownerID{uid: o.UID, gid: o.GID}, nil
}

func checkOwnerAndMode(info os.FileInfo, want ownerID, wantDir bool, wantPerm os.FileMode) error {
	return wrapStoreErr(secretstore.CheckOwnerAndMode(info, secretstore.OwnerID{UID: want.uid, GID: want.gid}, wantDir, wantPerm))
}

type fileStore struct {
	store *secretstore.Store
}

func openStore(ctx context.Context, dir string, create bool, hooks *storeHooks) (sessionStore, error) {
	return openFileStore(ctx, dir, create, hooks)
}

func openFileStore(ctx context.Context, dir string, create bool, hooks *storeHooks) (*fileStore, error) {
	var sh *secretstore.Hooks
	if hooks != nil {
		sh = &secretstore.Hooks{
			BeforeWrite:  hooks.beforeWrite,
			BeforeRename: hooks.beforeRename,
			BeforeRemove: hooks.beforeRemove,
		}
		if hooks.owner != nil {
			o := secretstore.OwnerID{UID: hooks.owner.uid, GID: hooks.owner.gid}
			sh.Owner = &o
		}
	}
	s, err := secretstore.Open(ctx, dir, secretstore.Options{
		FileName:     sessionFileName,
		LockFileName: lockFileName,
		TempPrefix:   tempPrefix,
		TempSuffix:   tempSuffix,
		MaxSize:      maxRecord,
		Create:       create,
		Hooks:        sh,
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrSessionMissing
		}
		return nil, wrapStoreErr(err)
	}
	return &fileStore{store: s}, nil
}

func (s *fileStore) read() ([]byte, error) {
	data, err := s.store.Read()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if errors.Is(err, secretstore.ErrInvalidSize) {
			return nil, errors.New("invalid stored subscription record size")
		}
		return nil, wrapStoreErr(err)
	}
	if len(data) == 0 || len(data) > maxRecord || data[0] != '{' || !json.Valid(data) {
		return nil, errors.New("invalid stored subscription record")
	}
	return data, nil
}

func (s *fileStore) write(data []byte) error {
	if len(data) == 0 || len(data) > maxRecord || data[0] != '{' || !json.Valid(data) {
		return errors.New("refusing to persist invalid subscription record")
	}
	return wrapStoreErr(s.store.Write(data))
}

func (s *fileStore) remove() error {
	return wrapStoreErr(s.store.Remove())
}

func invalidatedMarkerBytes(reason string, revocationConfirmed bool) []byte {
	rec := SessionRecord{
		Version:             1,
		Status:              StatusReauthRequired,
		Reason:              reason,
		RevocationConfirmed: revocationConfirmed,
	}
	data, _ := json.Marshal(rec)
	return append(data, '\n')
}

// writeMarker atomically replaces session.json with a tokenless reauth_required
// marker without falling back to unlinking the file. Use this when session.json
// is already in a durable tokenless transaction state (refresh_in_progress or
// revocation_in_progress) so that a write failure cannot delete an unconfirmed
// marker and permit silent re-enrollment.
func (s *fileStore) writeMarker(reason string, revocationConfirmed bool) error {
	return s.write(invalidatedMarkerBytes(reason, revocationConfirmed))
}

// failClosed replaces session.json with a tokenless reauth_required marker,
// falling back to unlinking session.json if atomic replacement fails.
// Because durable pre-dispatch states (access_check_in_progress,
// refresh_in_progress, revocation_in_progress) are persisted before network
// dispatch, even simultaneous write and unlink failures leave no reusable
// invalidated credentials on disk across process restarts.
func (s *fileStore) failClosed(reason string, revocationConfirmed bool) error {
	marker := invalidatedMarkerBytes(reason, revocationConfirmed)
	writeErr := s.write(marker)
	if writeErr == nil {
		return nil
	}
	removeErr := s.remove()
	if removeErr == nil {
		return nil
	}
	return errors.Join(writeErr, removeErr)
}

func (s *fileStore) removeOrFailClosed(revocationConfirmed bool) error {
	removeErr := s.remove()
	if removeErr == nil {
		return nil
	}
	reason := reasonRevocationUnconfirmed
	if revocationConfirmed {
		reason = reasonRevocationConfirmed
	}
	fallbackErr := s.writeMarker(reason, revocationConfirmed)
	if fallbackErr == nil {
		return removeErr
	}
	return errors.Join(removeErr, fallbackErr)
}

func (s *fileStore) close() error {
	return s.store.Close()
}
