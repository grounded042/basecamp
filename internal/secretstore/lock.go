package secretstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// FileLock holds an in-process and OS-level flock exclusive lock on a single
// lock file inside an owner-only directory. Closing the lock (or process exit)
// releases the lock so waiting processes can proceed safely.
type FileLock struct {
	dir           string
	lockPath      string
	ownerUID      uint32
	dirFile       *os.File
	dirInfo       os.FileInfo
	lockFile      *os.File
	lockInfo      os.FileInfo
	releaseInProc func()
}

// AcquireLock acquires a per-file exclusive in-process and cross-process flock
// lock on lockFileName inside an existing owner-only directory.
func AcquireLock(ctx context.Context, dir, lockFileName string) (*FileLock, error) {
	if !validBaseName(lockFileName) {
		return nil, fmt.Errorf("%w: invalid lock file name", ErrUnsafe)
	}
	owner, err := CurrentOwner()
	if err != nil {
		return nil, err
	}
	if dir == "" || strings.ContainsRune(dir, 0) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return nil, fmt.Errorf("%w: lock directory must be a clean absolute path", ErrUnsafe)
	}
	dirFile, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open lock directory safely", ErrUnsafe)
	}
	dirInfo, err := dirFile.Stat()
	if err != nil {
		dirFile.Close()
		return nil, err
	}
	if err := checkOwnerUIDAndPrivate(dirInfo, owner.UID, true); err != nil {
		dirFile.Close()
		return nil, err
	}
	linfo, err := os.Lstat(dir)
	if err != nil || !os.SameFile(linfo, dirInfo) {
		dirFile.Close()
		return nil, fmt.Errorf("%w: lock directory changed during open", ErrUnsafe)
	}
	_, key, ok := StatOwner(dirInfo)
	if !ok {
		dirFile.Close()
		return nil, ErrUnsafe
	}

	releaseInProc, err := acquireProcessLock(ctx, lockKey{dev: key.Dev, ino: key.Ino, lockName: lockFileName})
	if err != nil {
		dirFile.Close()
		return nil, err
	}

	lockPath := filepath.Join(dir, lockFileName)
	lockFile, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, FilePerm)
	if err != nil {
		releaseInProc()
		dirFile.Close()
		return nil, fmt.Errorf("%w: cannot open lock file", ErrUnsafe)
	}
	lockInfo, err := lockFile.Stat()
	if err != nil {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, err
	}
	if err := checkOwnerUIDAndPrivate(lockInfo, owner.UID, false); err != nil {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, err
	}
	if llinfo, err := os.Lstat(lockPath); err != nil || !os.SameFile(llinfo, lockInfo) {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, fmt.Errorf("%w: lock file changed during open", ErrUnsafe)
	}

	if err := flockContext(ctx, lockFile); err != nil {
		lockFile.Close()
		releaseInProc()
		dirFile.Close()
		return nil, err
	}

	l := &FileLock{
		dir:           dir,
		lockPath:      lockPath,
		ownerUID:      owner.UID,
		dirFile:       dirFile,
		dirInfo:       dirInfo,
		lockFile:      lockFile,
		lockInfo:      lockInfo,
		releaseInProc: releaseInProc,
	}
	if err := l.Verify(); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// Verify rechecks that the locked directory and lock file have not been
// replaced or had their ownership or permissions weakened.
func (l *FileLock) Verify() error {
	info, err := l.dirFile.Stat()
	if err != nil {
		return err
	}
	if err := checkOwnerUIDAndPrivate(info, l.ownerUID, true); err != nil {
		return err
	}
	linfo, err := os.Lstat(l.dir)
	if err != nil || !os.SameFile(linfo, l.dirInfo) || !os.SameFile(info, l.dirInfo) {
		return fmt.Errorf("%w: lock directory changed while locked", ErrUnsafe)
	}
	if llinfo, err := os.Lstat(l.lockPath); err != nil || !os.SameFile(llinfo, l.lockInfo) {
		return fmt.Errorf("%w: lock file was replaced while locked", ErrUnsafe)
	}
	return nil
}

// SyncDir flushes the locked directory metadata to stable storage.
func (l *FileLock) SyncDir() error {
	return SyncFile(l.dirFile)
}

// Close releases the OS flock and in-process lock.
func (l *FileLock) Close() error {
	var err error
	if l.lockFile != nil {
		_ = syscall.Flock(int(l.lockFile.Fd()), syscall.LOCK_UN)
		err = errors.Join(err, l.lockFile.Close())
		l.lockFile = nil
	}
	if l.dirFile != nil {
		err = errors.Join(err, l.dirFile.Close())
		l.dirFile = nil
	}
	if l.releaseInProc != nil {
		l.releaseInProc()
		l.releaseInProc = nil
	}
	return err
}

func checkOwnerUIDAndPrivate(info os.FileInfo, wantUID uint32, wantDir bool) error {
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
	if !ok || got.UID != wantUID {
		return fmt.Errorf("%w: unexpected ownership", ErrUnsafe)
	}
	if info.Mode().Perm()&0o077 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("%w: file or directory must be owner-only", ErrUnsafe)
	}
	return nil
}
