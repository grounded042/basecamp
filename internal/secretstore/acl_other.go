//go:build !darwin

package secretstore

// CheckNoACLFD is a no-op on non-Darwin platforms where macOS filesec ACLs do not apply.
func CheckNoACLFD(uintptr) error { return nil }

// CheckNoACLPath is a no-op on non-Darwin platforms where macOS filesec ACLs do not apply.
func CheckNoACLPath(string) error { return nil }
