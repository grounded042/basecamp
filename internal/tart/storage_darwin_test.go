package tart

import (
	"os"
	"syscall"
	"testing"
)

func TestAPFSVolumeUUID(t *testing.T) {
	f, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &fs); err != nil {
		t.Fatal(err)
	}
	if cString(fs.Fstypename[:]) != "apfs" {
		t.Skip("test directory is not on APFS")
	}
	uuid, err := filesystemUUID(f)
	if err != nil || !uuidPattern.MatchString(uuid) {
		t.Fatalf("APFS Volume UUID = %q, %v", uuid, err)
	}
	mount, id, _, err := readVolume(f)
	if err != nil || mount == "" || id != uuid {
		t.Fatalf("APFS volume probe = %q, %q, %v", mount, id, err)
	}
}
