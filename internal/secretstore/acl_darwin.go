//go:build darwin

package secretstore

import (
	"fmt"
	"sync"
	"syscall"

	"github.com/ebitengine/purego"
)

const filesecACL int32 = 5 // FILESEC_ACL from <sys/stat.h>

var (
	aclOnce              sync.Once
	aclInitErr           error
	filesecInit          func() uintptr
	filesecFree          func(fsec uintptr)
	filesecQueryProperty func(fsec uintptr, property int32, value *int32) int32
	fstatxNP             func(fd int32, sb *syscall.Stat_t, fsec uintptr) int32
	lstatxNP             func(path string, sb *syscall.Stat_t, fsec uintptr) int32
)

func initDarwinACL() error {
	aclOnce.Do(func() {
		lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW)
		if err != nil {
			aclInitErr = fmt.Errorf("load libSystem for ACL verification: %w", err)
			return
		}
		purego.RegisterLibFunc(&filesecInit, lib, "filesec_init")
		purego.RegisterLibFunc(&filesecFree, lib, "filesec_free")
		purego.RegisterLibFunc(&filesecQueryProperty, lib, "filesec_query_property")
		purego.RegisterLibFunc(&fstatxNP, lib, "fstatx_np")
		purego.RegisterLibFunc(&lstatxNP, lib, "lstatx_np")
	})
	return aclInitErr
}

// CheckNoACLFD rejects an open file descriptor that carries a macOS extended ACL.
func CheckNoACLFD(fd uintptr) error {
	if err := initDarwinACL(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafe, err)
	}
	fsec := filesecInit()
	if fsec == 0 {
		return fmt.Errorf("%w: could not allocate filesec for ACL verification", ErrUnsafe)
	}
	defer filesecFree(fsec)

	var sb syscall.Stat_t
	if fstatxNP(int32(fd), &sb, fsec) != 0 {
		return fmt.Errorf("%w: could not inspect extended security attributes", ErrUnsafe)
	}
	var hasACL int32 = -1
	if filesecQueryProperty(fsec, filesecACL, &hasACL) != 0 {
		return fmt.Errorf("%w: could not query extended ACL property", ErrUnsafe)
	}
	if hasACL != 0 {
		return fmt.Errorf("%w: extended ACL is not allowed", ErrUnsafe)
	}
	return nil
}

// CheckNoACLPath rejects a path (without following symlinks) that carries a macOS extended ACL.
func CheckNoACLPath(path string) error {
	if err := initDarwinACL(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafe, err)
	}
	fsec := filesecInit()
	if fsec == 0 {
		return fmt.Errorf("%w: could not allocate filesec for ACL verification", ErrUnsafe)
	}
	defer filesecFree(fsec)

	var sb syscall.Stat_t
	if lstatxNP(path, &sb, fsec) != 0 {
		return fmt.Errorf("%w: could not inspect path extended security attributes", ErrUnsafe)
	}
	var hasACL int32 = -1
	if filesecQueryProperty(fsec, filesecACL, &hasACL) != 0 {
		return fmt.Errorf("%w: could not query path extended ACL property", ErrUnsafe)
	}
	if hasACL != 0 {
		return fmt.Errorf("%w: extended ACL is not allowed", ErrUnsafe)
	}
	return nil
}
