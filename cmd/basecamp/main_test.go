package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLocalTokenInput(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "regular"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if localTokenInput(file) {
		t.Fatal("regular file was accepted as a credential channel")
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	if !localTokenInput(reader) {
		t.Fatal("private pipe was rejected")
	}

	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(pair[1])
	socket := os.NewFile(uintptr(pair[0]), "private-pair")
	defer socket.Close()
	if !localTokenInput(socket) {
		t.Fatal("Unix socketpair was rejected")
	}
}
