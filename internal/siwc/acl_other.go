//go:build !darwin

package siwc

func checkNoACLFD(uintptr) error  { return nil }
func checkNoACLPath(string) error { return nil }
