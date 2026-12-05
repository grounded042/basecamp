package siwc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	sessionFileName = "session.json"
	lockFileName    = "session.lock"
	tempPrefix      = ".session-"
	tempSuffix      = ".tmp"
	storeDirPerm    = 0o700
	storeFilePerm   = 0o600
	permMask        = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky
)

var (
	ErrUnsafeStore      = errors.New("standing SIWC credential store path, ownership, or permissions are unsafe")
	ErrStoreQuarantined = errors.New("standing SIWC credential store is quarantined after simultaneous persistence and invalidation failure; run revoke and verify disconnection in ChatGPT Settings")
)

type ownerID struct {
	uid uint32
	gid uint32
}

type storeHooks struct {
	owner          *ownerID
	beforeWrite    func(call int, data []byte) error
	beforeRename   func(call int, tmpPath string, data []byte) error
	beforeRemove   func() error
	beforeTruncate func() error
}

type dirKey struct {
	dev uint64
	ino uint64
}

var (
	processLocksMu sync.Mutex
	processLocks   = make(map[dirKey]chan struct{})

	poisonedMu     sync.Mutex
	poisonedStores = make(map[dirKey]string)
)

func quarantineStore(key dirKey, reason string) {
	poisonedMu.Lock()
	poisonedStores[key] = reason
	poisonedMu.Unlock()
}

func clearQuarantine(key dirKey) {
	poisonedMu.Lock()
	delete(poisonedStores, key)
	poisonedMu.Unlock()
}

func isQuarantined(key dirKey) (string, bool) {
	poisonedMu.Lock()
	reason, ok := poisonedStores[key]
	poisonedMu.Unlock()
	return reason, ok
}

func acquireProcessLock(ctx context.Context, key dirKey) (func(), error) {
	processLocksMu.Lock()
	ch := processLocks[key]
	if ch == nil {
		ch = make(chan struct{}, 1)
		processLocks[key] = ch
	}
	processLocksMu.Unlock()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func currentOwner() (ownerID, error) {
	uid := os.Geteuid()
	if uid == 0 {
		return ownerID{}, fmt.Errorf("%w: root execution is not allowed", ErrUnsafeStore)
	}
	return ownerID{uid: uint32(uid), gid: uint32(os.Getegid())}, nil
}

func statOwner(info os.FileInfo) (ownerID, dirKey, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ownerID{}, dirKey{}, false
	}
	return ownerID{uid: stat.Uid, gid: stat.Gid}, dirKey{dev: uint64(stat.Dev), ino: uint64(stat.Ino)}, true
}

func checkOwnerAndMode(info os.FileInfo, want ownerID, wantDir bool, wantPerm os.FileMode) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlink is not allowed", ErrUnsafeStore)
	}
	if wantDir {
		if !info.IsDir() {
			return fmt.Errorf("%w: expected directory", ErrUnsafeStore)
		}
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: expected regular file", ErrUnsafeStore)
	}
	got, _, ok := statOwner(info)
	if !ok || got.uid != want.uid || got.gid != want.gid {
		return fmt.Errorf("%w: unexpected ownership", ErrUnsafeStore)
	}
	if info.Mode()&permMask != wantPerm {
		return fmt.Errorf("%w: expected mode %04o", ErrUnsafeStore, wantPerm)
	}
	return nil
}

func validateStorePath(dir string, want ownerID) (string, error) {
	if dir == "" || strings.ContainsRune(dir, 0) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return "", fmt.Errorf("%w: store directory must be a clean absolute path", ErrUnsafeStore)
	}
	if dir == "/nix/store" || strings.HasPrefix(dir, "/nix/store/") {
		return "", fmt.Errorf("%w: credentials may not live in /nix/store", ErrUnsafeStore)
	}
	parent := filepath.Dir(dir)
	if parent == "/" {
		return "", fmt.Errorf("%w: store directory must live beneath a private service directory", ErrUnsafeStore)
	}
	parts := strings.Split(strings.TrimPrefix(parent, "/"), "/")
	cur := ""
	for _, part := range parts {
		cur += "/" + part
		info, err := os.Lstat(cur)
		if err != nil {
			return "", fmt.Errorf("%w: cannot inspect parent directory", ErrUnsafeStore)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", fmt.Errorf("%w: symlink or non-directory in store path", ErrUnsafeStore)
		}
		got, _, ok := statOwner(info)
		if !ok || (got.uid != 0 && got.uid != want.uid) {
			return "", fmt.Errorf("%w: untrusted ancestor ownership", ErrUnsafeStore)
		}
		if info.Mode().Perm()&0o022 != 0 && (got.uid != 0 || info.Mode()&os.ModeSticky == 0) {
			return "", fmt.Errorf("%w: writable ancestor directory", ErrUnsafeStore)
		}
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return "", fmt.Errorf("%w: cannot inspect service parent directory", ErrUnsafeStore)
	}
	if err := checkOwnerAndMode(parentInfo, want, true, storeDirPerm); err != nil {
		return "", err
	}
	if err := checkNoACLPath(parent); err != nil {
		return "", err
	}
	return parent, nil
}

type fileStore struct {
	dir           string
	owner         ownerID
	key           dirKey
	dirFile       *os.File
	dirInfo       os.FileInfo
	lockFile      *os.File
	lockInfo      os.FileInfo
	releaseInProc func()
	hooks         *storeHooks
	writeCalls    int
}

func openStore(ctx context.Context, dir string, create, allowQuarantined bool, hooks *storeHooks) (sessionStore, error) {
	return openFileStore(ctx, dir, create, allowQuarantined, hooks)
}

func openFileStore(ctx context.Context, dir string, create, allowQuarantined bool, hooks *storeHooks) (*fileStore, error) {
	owner, err := currentOwner()
	if err != nil {
		return nil, err
	}
	if hooks != nil && hooks.owner != nil {
		owner = *hooks.owner
	}
	parent, err := validateStorePath(dir, owner)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !create {
				return nil, ErrSessionMissing
			}
			if mkErr := os.Mkdir(dir, storeDirPerm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return nil, fmt.Errorf("could not create credential store directory: %w", mkErr)
			}
			if parentFile, pErr := os.OpenFile(parent, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0); pErr == nil {
				syncErr := syncFile(parentFile)
				closeErr := parentFile.Close()
				if syncErr != nil || closeErr != nil {
					return nil, errors.Join(syncErr, closeErr)
				}
			}
		} else {
			return nil, fmt.Errorf("%w: cannot inspect store directory", ErrUnsafeStore)
		}
	}

	dirFile, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open store directory safely", ErrUnsafeStore)
	}
	dirInfo, err := dirFile.Stat()
	if err != nil {
		dirFile.Close()
		return nil, err
	}
	if err := checkOwnerAndMode(dirInfo, owner, true, storeDirPerm); err != nil {
		dirFile.Close()
		return nil, err
	}
	if err := checkNoACLFD(dirFile.Fd()); err != nil {
		dirFile.Close()
		return nil, err
	}
	linfo, err := os.Lstat(dir)
	if err != nil || !os.SameFile(linfo, dirInfo) {
		dirFile.Close()
		return nil, fmt.Errorf("%w: store directory changed during open", ErrUnsafeStore)
	}
	_, key, ok := statOwner(dirInfo)
	if !ok {
		dirFile.Close()
		return nil, ErrUnsafeStore
	}

	releaseInProc, err := acquireProcessLock(ctx, key)
	if err != nil {
		dirFile.Close()
		return nil, err
	}

	if !allowQuarantined {
		if _, poisoned := isQuarantined(key); poisoned {
			releaseInProc()
			dirFile.Close()
			return nil, fmt.Errorf("%w: %w", ErrUnsafeStore, ErrStoreQuarantined)
		}
	}

	lockPath := filepath.Join(dir, lockFileName)
	lockFile, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, storeFilePerm)
	if err != nil {
		releaseInProc()
		dirFile.Close()
		return nil, fmt.Errorf("%w: cannot open credential store lock", ErrUnsafeStore)
	}
	lockInfo, err := lockFile.Stat()
	if err != nil {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, err
	}
	if err := checkOwnerAndMode(lockInfo, owner, false, storeFilePerm); err != nil {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, err
	}
	if err := checkNoACLFD(lockFile.Fd()); err != nil {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, err
	}
	if llinfo, err := os.Lstat(lockPath); err != nil || !os.SameFile(llinfo, lockInfo) {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, fmt.Errorf("%w: credential store lock changed during open", ErrUnsafeStore)
	}

	if err := flockContext(ctx, lockFile); err != nil {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, err
	}

	s := &fileStore{
		dir:           dir,
		owner:         owner,
		key:           key,
		dirFile:       dirFile,
		dirInfo:       dirInfo,
		lockFile:      lockFile,
		lockInfo:      lockInfo,
		releaseInProc: releaseInProc,
		hooks:         hooks,
	}
	if err := s.verifyDir(); err != nil {
		_ = s.close()
		return nil, err
	}
	if llinfo, err := os.Lstat(lockPath); err != nil || !os.SameFile(llinfo, lockInfo) {
		_ = s.close()
		return nil, fmt.Errorf("%w: credential store lock was replaced", ErrUnsafeStore)
	}
	if err := s.cleanupTempFiles(); err != nil {
		_ = s.close()
		return nil, err
	}
	return s, nil
}

func flockContext(ctx context.Context, f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("could not lock credential store: %w", err)
		}
		timer := time.NewTimer(15 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *fileStore) verifyDir() error {
	info, err := s.dirFile.Stat()
	if err != nil {
		return err
	}
	if err := checkOwnerAndMode(info, s.owner, true, storeDirPerm); err != nil {
		return err
	}
	if err := checkNoACLFD(s.dirFile.Fd()); err != nil {
		return err
	}
	linfo, err := os.Lstat(s.dir)
	if err != nil || !os.SameFile(linfo, s.dirInfo) || !os.SameFile(info, s.dirInfo) {
		return fmt.Errorf("%w: store directory changed while locked", ErrUnsafeStore)
	}
	return nil
}

func (s *fileStore) cleanupTempFiles() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	removed := false
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, tempPrefix) || !strings.HasSuffix(name, tempSuffix) {
			continue
		}
		p := filepath.Join(s.dir, name)
		info, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		removed = true
	}
	if removed {
		return syncFile(s.dirFile)
	}
	return nil
}

func (s *fileStore) sessionPath() string {
	return filepath.Join(s.dir, sessionFileName)
}

func (s *fileStore) read() ([]byte, error) {
	if err := s.verifyDir(); err != nil {
		return nil, err
	}
	path := s.sessionPath()
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: cannot open credential file safely", ErrUnsafeStore)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := checkOwnerAndMode(info, s.owner, false, storeFilePerm); err != nil {
		return nil, err
	}
	if err := checkNoACLFD(f.Fd()); err != nil {
		return nil, err
	}
	linfo, err := os.Lstat(path)
	if err != nil || !os.SameFile(linfo, info) {
		return nil, fmt.Errorf("%w: credential file changed during read", ErrUnsafeStore)
	}
	if info.Size() <= 0 || info.Size() > maxRecord {
		return nil, errors.New("invalid stored subscription record size")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err != nil || len(data) == 0 || len(data) > maxRecord || data[0] != '{' || !json.Valid(data) {
		return nil, errors.New("invalid stored subscription record")
	}
	return data, nil
}

func (s *fileStore) write(data []byte) error {
	s.writeCalls++
	if s.hooks != nil && s.hooks.beforeWrite != nil {
		if err := s.hooks.beforeWrite(s.writeCalls, data); err != nil {
			return err
		}
	}
	if len(data) == 0 || len(data) > maxRecord || data[0] != '{' || !json.Valid(data) {
		return errors.New("refusing to persist invalid subscription record")
	}
	if err := s.verifyDir(); err != nil {
		return err
	}
	dest := s.sessionPath()
	if info, err := os.Lstat(dest); err == nil {
		if err := checkOwnerAndMode(info, s.owner, false, storeFilePerm); err != nil {
			return err
		}
		if err := checkNoACLPath(dest); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(s.dir, tempPrefix+hex.EncodeToString(nonce[:])+tempSuffix)
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, storeFilePerm)
	if err != nil {
		return err
	}
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	if err := checkOwnerAndMode(info, s.owner, false, storeFilePerm); err != nil {
		_ = f.Close()
		return err
	}
	if err := checkNoACLFD(f.Fd()); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := syncFile(f); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if s.hooks != nil && s.hooks.beforeRename != nil {
		if err := s.hooks.beforeRename(s.writeCalls, tmpPath, data); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	removeTmp = false
	if err := syncFile(s.dirFile); err != nil {
		return err
	}
	if destInfo, err := os.Lstat(dest); err != nil {
		return err
	} else if err := checkOwnerAndMode(destInfo, s.owner, false, storeFilePerm); err != nil {
		return err
	} else if err := checkNoACLPath(dest); err != nil {
		return err
	}
	return nil
}

func (s *fileStore) remove() error {
	if s.hooks != nil && s.hooks.beforeRemove != nil {
		if err := s.hooks.beforeRemove(); err != nil {
			return err
		}
	}
	if err := s.verifyDir(); err != nil {
		return err
	}
	dest := s.sessionPath()
	info, err := os.Lstat(dest)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			clearQuarantine(s.key)
			return nil
		}
		return err
	}
	if err := checkOwnerAndMode(info, s.owner, false, storeFilePerm); err != nil {
		return err
	}
	if err := checkNoACLPath(dest); err != nil {
		return err
	}
	if err := os.Remove(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncFile(s.dirFile); err != nil {
		return err
	}
	clearQuarantine(s.key)
	return nil
}

func (s *fileStore) truncateInPlace(marker []byte) error {
	if s.hooks != nil && s.hooks.beforeTruncate != nil {
		if err := s.hooks.beforeTruncate(); err != nil {
			return err
		}
	}
	if err := s.verifyDir(); err != nil {
		return err
	}
	dest := s.sessionPath()
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			clearQuarantine(s.key)
			return nil
		}
		return err
	}
	info, statErr := f.Stat()
	if statErr != nil || checkOwnerAndMode(info, s.owner, false, storeFilePerm) != nil || checkNoACLFD(f.Fd()) != nil {
		_ = f.Close()
		return fmt.Errorf("%w: could not safely truncate credential file", ErrUnsafeStore)
	}
	// Best-effort write of the smaller tokenless marker; even if writing fails
	// (e.g., ENOSPC), the file was already truncated to 0 bytes so old tokens
	// are wiped and subsequent reads fail closed.
	if len(marker) > 0 {
		_, _ = f.Write(marker)
	}
	syncErr := syncFile(f)
	closeErr := f.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return err
	}
	clearQuarantine(s.key)
	return nil
}

func invalidatedMarkerBytes(reason string, revocationConfirmed bool) []byte {
	rec := SessionRecord{
		Status:              "reauth_required",
		Reason:              reason,
		RevocationConfirmed: revocationConfirmed,
	}
	data, _ := json.Marshal(rec)
	return append(data, '\n')
}

// failClosed guarantees stale credentials cannot be silently reused even when
// atomic persistence, marker replacement, and file removal fail simultaneously:
// 1. Atomic write of tokenless reauth_required marker
// 2. Unlink session.json
// 3. In-place O_TRUNC overwrite of session.json
// 4. In-process per-inode quarantine latch refusing all subsequent access/enroll
func (s *fileStore) failClosed(reason string, revocationConfirmed bool) error {
	marker := invalidatedMarkerBytes(reason, revocationConfirmed)
	writeErr := s.write(marker)
	if writeErr == nil {
		clearQuarantine(s.key)
		return nil
	}
	removeErr := s.remove()
	if removeErr == nil {
		return nil
	}
	truncErr := s.truncateInPlace(marker)
	if truncErr == nil {
		return nil
	}
	quarantineStore(s.key, reason)
	return errors.Join(ErrStoreQuarantined, writeErr, removeErr, truncErr)
}

func (s *fileStore) removeOrFailClosed(revocationConfirmed bool) error {
	removeErr := s.remove()
	if removeErr == nil {
		return nil
	}
	reason := "revocation_unconfirmed"
	if revocationConfirmed {
		reason = "revocation_confirmed"
	}
	fallbackErr := s.failClosed(reason, revocationConfirmed)
	if fallbackErr == nil {
		return removeErr
	}
	return errors.Join(removeErr, fallbackErr)
}

func (s *fileStore) close() error {
	var err error
	if s.lockFile != nil {
		_ = syscall.Flock(int(s.lockFile.Fd()), syscall.LOCK_UN)
		err = errors.Join(err, s.lockFile.Close())
		s.lockFile = nil
	}
	if s.dirFile != nil {
		err = errors.Join(err, s.dirFile.Close())
		s.dirFile = nil
	}
	if s.releaseInProc != nil {
		s.releaseInProc()
		s.releaseInProc = nil
	}
	return err
}
