package tart

import (
	"encoding/hex"
	"errors"
	"math"
	"os"
	"sync"
	"syscall"

	"github.com/ebitengine/purego"
)

// Darwin sys/mount.h.
const (
	mountReadOnly     = 0x00000001
	mountLocal        = 0x00001000
	mountIgnoreOwners = 0x00200000
)

func readVolume(f *os.File) (mount, uuid string, free uint64, err error) {
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &fs); err != nil {
		return "", "", 0, err
	}
	if cString(fs.Fstypename[:]) != "apfs" || fs.Flags&mountLocal == 0 ||
		fs.Flags&(mountReadOnly|mountIgnoreOwners) != 0 {
		return "", "", 0, errors.New("requires a local, writable APFS mount with ownership enabled")
	}
	blockSize := uint64(fs.Bsize)
	if blockSize == 0 || fs.Bavail > math.MaxUint64/blockSize {
		return "", "", 0, errors.New("invalid available block count")
	}
	id, err := filesystemUUID(f)
	return cString(fs.Mntonname[:]), id, fs.Bavail * blockSize, err
}

func cString(value []int8) string {
	bytes := make([]byte, 0, len(value))
	for _, c := range value {
		if c == 0 {
			break
		}
		bytes = append(bytes, byte(c))
	}
	return string(bytes)
}

// Darwin sys/attr.h. Volume attributes can be read through an open directory
// on the volume, so the UUID and statfs refer to the same filesystem.
type attrList struct {
	count, reserved                 uint16
	common, volume, dir, file, fork uint32
}

type uuidAttribute struct {
	length uint32
	value  [16]byte
}

var getVolumeAttr = sync.OnceValues(func() (func(int32, *attrList, *uuidAttribute, uintptr, uintptr) int32, error) {
	lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW)
	if err != nil {
		return nil, err
	}
	symbol, err := purego.Dlsym(lib, "fgetattrlist")
	if err != nil {
		return nil, err
	}
	var getAttr func(int32, *attrList, *uuidAttribute, uintptr, uintptr) int32
	purego.RegisterFunc(&getAttr, symbol)
	return getAttr, nil
})

func filesystemUUID(f *os.File) (string, error) {
	getAttr, err := getVolumeAttr()
	if err != nil {
		return "", err
	}
	const attrVolInfo, attrVolUUID = 0x80000000, 0x00040000
	const uuidAttributeSize = 20
	attrs := attrList{count: 5, volume: attrVolInfo | attrVolUUID}
	var result uuidAttribute
	if getAttr(int32(f.Fd()), &attrs, &result, uuidAttributeSize, 0) != 0 ||
		result.length != uuidAttributeSize || result.value == [16]byte{} {
		return "", errors.New("could not read APFS Volume UUID")
	}
	id := hex.EncodeToString(result.value[:])
	return id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:], nil
}
