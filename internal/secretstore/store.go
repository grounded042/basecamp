// Package secretstore implements restricted owner-only file persistence with
// path, ownership, mode, symlink, macOS extended ACL, flock, and atomic sync checks.
package secretstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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
	DirPerm  os.FileMode = 0o700
	FilePerm os.FileMode = 0o600
	PermMask os.FileMode = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky
)

var (
	ErrUnsafe      = errors.New("credential store path, ownership, or permissions are unsafe")
	ErrInvalidSize = errors.New("invalid stored credential size")
)

type OwnerID struct {
	UID uint32
	GID uint32
}

type DirKey struct {
	Dev uint64
	Ino uint64
}

type Hooks struct {
	Owner        *OwnerID
	BeforeWrite  func(call int, data []byte) error
	BeforeRename func(call int, tmpPath string, data []byte) error
	BeforeRemove func() error
}

type Options struct {
	FileName     string
	LockFileName string
	TempPrefix   string
	TempSuffix   string
	MaxSize      int
	Create       bool
	Hooks        *Hooks
}

type lockKey struct {
	dev      uint64
	ino      uint64
	lockName string
}

var (
	processLocksMu sync.Mutex
	processLocks   = make(map[lockKey]chan struct{})
)

func acquireProcessLock(ctx context.Context, key lockKey) (func(), error) {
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

func CurrentOwner() (OwnerID, error) {
	uid := os.Geteuid()
	if uid == 0 {
		return OwnerID{}, fmt.Errorf("%w: root execution is not allowed", ErrUnsafe)
	}
	return OwnerID{UID: uint32(uid), GID: uint32(os.Getegid())}, nil
}

func StatOwner(info os.FileInfo) (OwnerID, DirKey, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return OwnerID{}, DirKey{}, false
	}
	return OwnerID{UID: stat.Uid, GID: stat.Gid}, DirKey{Dev: uint64(stat.Dev), Ino: uint64(stat.Ino)}, true
}

func CheckOwnerAndMode(info os.FileInfo, want OwnerID, wantDir bool, wantPerm os.FileMode) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlink is not allowed", ErrUnsafe)
	}
	if wantDir {
		if !info.IsDir() {
			return fmt.Errorf("%w: expected directory", ErrUnsafe)
		}
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: expected regular file", ErrUnsafe)
	}
	got, _, ok := StatOwner(info)
	if !ok || got.UID != want.UID || got.GID != want.GID {
		return fmt.Errorf("%w: unexpected ownership", ErrUnsafe)
	}
	if info.Mode()&PermMask != wantPerm {
		return fmt.Errorf("%w: expected mode %04o", ErrUnsafe, wantPerm)
	}
	return nil
}

func ValidateStorePath(dir string, want OwnerID) (string, error) {
	if dir == "" || strings.ContainsRune(dir, 0) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return "", fmt.Errorf("%w: store directory must be a clean absolute path", ErrUnsafe)
	}
	if dir == "/nix/store" || strings.HasPrefix(dir, "/nix/store/") {
		return "", fmt.Errorf("%w: credentials may not live in /nix/store", ErrUnsafe)
	}
	parent := filepath.Dir(dir)
	if parent == "/" {
		return "", fmt.Errorf("%w: store directory must live beneath a private service directory", ErrUnsafe)
	}
	parts := strings.Split(strings.TrimPrefix(parent, "/"), "/")
	cur := ""
	for _, part := range parts {
		cur += "/" + part
		info, err := os.Lstat(cur)
		if err != nil {
			return "", fmt.Errorf("%w: cannot inspect parent directory", ErrUnsafe)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", fmt.Errorf("%w: symlink or non-directory in store path", ErrUnsafe)
		}
		got, _, ok := StatOwner(info)
		if !ok || (got.UID != 0 && got.UID != want.UID) {
			return "", fmt.Errorf("%w: untrusted ancestor ownership", ErrUnsafe)
		}
		if info.Mode().Perm()&0o022 != 0 && (got.UID != 0 || info.Mode()&os.ModeSticky == 0) {
			return "", fmt.Errorf("%w: writable ancestor directory", ErrUnsafe)
		}
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return "", fmt.Errorf("%w: cannot inspect service parent directory", ErrUnsafe)
	}
	if err := CheckOwnerAndMode(parentInfo, want, true, DirPerm); err != nil {
		return "", err
	}
	if err := CheckNoACLPath(parent); err != nil {
		return "", err
	}
	return parent, nil
}

func validBaseName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\x00")
}

type Store struct {
	dir           string
	opts          Options
	owner         OwnerID
	key           DirKey
	dirFile       *os.File
	dirInfo       os.FileInfo
	lockFile      *os.File
	lockInfo      os.FileInfo
	releaseInProc func()
	writeCalls    int
}

func Open(ctx context.Context, dir string, opts Options) (*Store, error) {
	if !validBaseName(opts.FileName) || !validBaseName(opts.LockFileName) || opts.FileName == opts.LockFileName ||
		opts.TempPrefix == "" || strings.ContainsAny(opts.TempPrefix, "/\x00") ||
		opts.TempSuffix == "" || strings.ContainsAny(opts.TempSuffix, "/\x00") || opts.MaxSize <= 0 {
		return nil, fmt.Errorf("%w: invalid store options", ErrUnsafe)
	}
	owner, err := CurrentOwner()
	if err != nil {
		return nil, err
	}
	if opts.Hooks != nil && opts.Hooks.Owner != nil {
		owner = *opts.Hooks.Owner
	}
	parent, err := ValidateStorePath(dir, owner)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !opts.Create {
				return nil, os.ErrNotExist
			}
			if mkErr := os.Mkdir(dir, DirPerm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return nil, fmt.Errorf("could not create credential store directory: %w", mkErr)
			}
			if parentFile, pErr := os.OpenFile(parent, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0); pErr == nil {
				syncErr := SyncFile(parentFile)
				closeErr := parentFile.Close()
				if syncErr != nil || closeErr != nil {
					return nil, errors.Join(syncErr, closeErr)
				}
			}
		} else {
			return nil, fmt.Errorf("%w: cannot inspect store directory", ErrUnsafe)
		}
	}

	dirFile, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open store directory safely", ErrUnsafe)
	}
	dirInfo, err := dirFile.Stat()
	if err != nil {
		dirFile.Close()
		return nil, err
	}
	if err := CheckOwnerAndMode(dirInfo, owner, true, DirPerm); err != nil {
		dirFile.Close()
		return nil, err
	}
	if err := CheckNoACLFD(dirFile.Fd()); err != nil {
		dirFile.Close()
		return nil, err
	}
	linfo, err := os.Lstat(dir)
	if err != nil || !os.SameFile(linfo, dirInfo) {
		dirFile.Close()
		return nil, fmt.Errorf("%w: store directory changed during open", ErrUnsafe)
	}
	_, key, ok := StatOwner(dirInfo)
	if !ok {
		dirFile.Close()
		return nil, ErrUnsafe
	}

	releaseInProc, err := acquireProcessLock(ctx, lockKey{dev: key.Dev, ino: key.Ino, lockName: opts.LockFileName})
	if err != nil {
		dirFile.Close()
		return nil, err
	}

	lockPath := filepath.Join(dir, opts.LockFileName)
	lockFile, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, FilePerm)
	if err != nil {
		releaseInProc()
		dirFile.Close()
		return nil, fmt.Errorf("%w: cannot open credential store lock", ErrUnsafe)
	}
	lockInfo, err := lockFile.Stat()
	if err != nil {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, err
	}
	if err := CheckOwnerAndMode(lockInfo, owner, false, FilePerm); err != nil {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, err
	}
	if err := CheckNoACLFD(lockFile.Fd()); err != nil {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, err
	}
	if llinfo, err := os.Lstat(lockPath); err != nil || !os.SameFile(llinfo, lockInfo) {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, fmt.Errorf("%w: credential store lock changed during open", ErrUnsafe)
	}

	if err := flockContext(ctx, lockFile); err != nil {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, err
	}

	s := &Store{
		dir:           dir,
		opts:          opts,
		owner:         owner,
		key:           key,
		dirFile:       dirFile,
		dirInfo:       dirInfo,
		lockFile:      lockFile,
		lockInfo:      lockInfo,
		releaseInProc: releaseInProc,
	}
	if err := s.VerifyDir(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if llinfo, err := os.Lstat(lockPath); err != nil || !os.SameFile(llinfo, lockInfo) {
		_ = s.Close()
		return nil, fmt.Errorf("%w: credential store lock was replaced", ErrUnsafe)
	}
	if err := s.cleanupTempFiles(); err != nil {
		_ = s.Close()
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

func (s *Store) Path() string {
	return filepath.Join(s.dir, s.opts.FileName)
}

func (s *Store) VerifyDir() error {
	info, err := s.dirFile.Stat()
	if err != nil {
		return err
	}
	if err := CheckOwnerAndMode(info, s.owner, true, DirPerm); err != nil {
		return err
	}
	if err := CheckNoACLFD(s.dirFile.Fd()); err != nil {
		return err
	}
	linfo, err := os.Lstat(s.dir)
	if err != nil || !os.SameFile(linfo, s.dirInfo) || !os.SameFile(info, s.dirInfo) {
		return fmt.Errorf("%w: store directory changed while locked", ErrUnsafe)
	}
	return nil
}

func (s *Store) cleanupTempFiles() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	removed := false
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, s.opts.TempPrefix) || !strings.HasSuffix(name, s.opts.TempSuffix) {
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
		return SyncFile(s.dirFile)
	}
	return nil
}

// Exists checks whether the target file exists and, if present, validates its
// type, ownership, 0600 mode, and absence of extended ACLs.
func (s *Store) Exists() (bool, error) {
	if err := s.VerifyDir(); err != nil {
		return false, err
	}
	dest := s.Path()
	info, err := os.Lstat(dest)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if err := CheckOwnerAndMode(info, s.owner, false, FilePerm); err != nil {
		return false, err
	}
	if err := CheckNoACLPath(dest); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) Read() ([]byte, error) {
	if err := s.VerifyDir(); err != nil {
		return nil, err
	}
	return readFile(s.Path(), s.owner, s.opts.MaxSize)
}

// ReadSnapshot inspects one atomically replaced credential record without
// creating a lock, cleaning temporary files, or modifying the store.
func ReadSnapshot(dir, fileName string, maxSize int, owner OwnerID) ([]byte, error) {
	if !validBaseName(fileName) || maxSize <= 0 {
		return nil, ErrUnsafe
	}
	if _, err := ValidateStorePath(dir, owner); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if err := CheckOwnerAndMode(info, owner, true, DirPerm); err != nil {
		return nil, err
	}
	if err := CheckNoACLPath(dir); err != nil {
		return nil, err
	}
	data, err := readFile(filepath.Join(dir, fileName), owner, maxSize)
	if after, statErr := os.Lstat(dir); statErr != nil || !os.SameFile(info, after) {
		return nil, ErrUnsafe
	}
	return data, err
}

func readFile(path string, owner OwnerID, maxSize int) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("%w: cannot open credential file safely", ErrUnsafe)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := CheckOwnerAndMode(info, owner, false, FilePerm); err != nil {
		return nil, err
	}
	if err := CheckNoACLFD(f.Fd()); err != nil {
		return nil, err
	}
	linfo, err := os.Lstat(path)
	if err != nil || !os.SameFile(linfo, info) {
		return nil, fmt.Errorf("%w: credential file changed during read", ErrUnsafe)
	}
	if info.Size() <= 0 || info.Size() > int64(maxSize) {
		return nil, ErrInvalidSize
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(maxSize)+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > maxSize {
		return nil, ErrInvalidSize
	}
	return data, nil
}

func (s *Store) Write(data []byte) error {
	s.writeCalls++
	if s.opts.Hooks != nil && s.opts.Hooks.BeforeWrite != nil {
		if err := s.opts.Hooks.BeforeWrite(s.writeCalls, data); err != nil {
			return err
		}
	}
	if len(data) == 0 || len(data) > s.opts.MaxSize {
		return ErrInvalidSize
	}
	if err := s.VerifyDir(); err != nil {
		return err
	}
	dest := s.Path()
	if info, err := os.Lstat(dest); err == nil {
		if err := CheckOwnerAndMode(info, s.owner, false, FilePerm); err != nil {
			return err
		}
		if err := CheckNoACLPath(dest); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(s.dir, s.opts.TempPrefix+hex.EncodeToString(nonce[:])+s.opts.TempSuffix)
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, FilePerm)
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
	if err := CheckOwnerAndMode(info, s.owner, false, FilePerm); err != nil {
		_ = f.Close()
		return err
	}
	if err := CheckNoACLFD(f.Fd()); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := SyncFile(f); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if s.opts.Hooks != nil && s.opts.Hooks.BeforeRename != nil {
		if err := s.opts.Hooks.BeforeRename(s.writeCalls, tmpPath, data); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	removeTmp = false
	if err := SyncFile(s.dirFile); err != nil {
		return err
	}
	if destInfo, err := os.Lstat(dest); err != nil {
		return err
	} else if err := CheckOwnerAndMode(destInfo, s.owner, false, FilePerm); err != nil {
		return err
	} else if err := CheckNoACLPath(dest); err != nil {
		return err
	}
	return nil
}

func (s *Store) Remove() error {
	if s.opts.Hooks != nil && s.opts.Hooks.BeforeRemove != nil {
		if err := s.opts.Hooks.BeforeRemove(); err != nil {
			return err
		}
	}
	if err := s.VerifyDir(); err != nil {
		return err
	}
	dest := s.Path()
	info, err := os.Lstat(dest)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := CheckOwnerAndMode(info, s.owner, false, FilePerm); err != nil {
		return err
	}
	if err := CheckNoACLPath(dest); err != nil {
		return err
	}
	if err := os.Remove(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := SyncFile(s.dirFile); err != nil {
		return err
	}
	return nil
}

func (s *Store) Close() error {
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
