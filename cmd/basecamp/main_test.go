package main

import (
	"io"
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
	sender := os.NewFile(uintptr(pair[1]), "sender")
	socket := os.NewFile(uintptr(pair[0]), "private-pair")
	defer socket.Close()
	_, writeErr := sender.WriteString("synthetic")
	closeErr := sender.Close()
	if writeErr != nil || closeErr != nil {
		t.Fatalf("write and close the sender: %v, %v", writeErr, closeErr)
	}
	if !localTokenInput(socket) {
		t.Fatal("Unix socketpair was rejected after the sender closed")
	}
	if data, err := io.ReadAll(socket); err != nil || string(data) != "synthetic" {
		t.Fatalf("read the buffered synthetic token: %v", err)
	}
}

func TestRunRejectsInvalidSubscriptionModelFlag(t *testing.T) {
	if err := run(t.Context(), []string{
		"run", "-agent", "mock", "-model", "gpt-6.2-sol",
		"-task", "check flag", "-image", "/tmp/img", "-image-sha256", "abc",
		"-repo", "/tmp/repo", "-out", "/tmp/out.patch",
	}); err == nil {
		t.Fatal("expected -model to be rejected for non-subscription agent")
	}
	if err := run(t.Context(), []string{
		"run", "-agent", "codex-subscription", "-codex-bin", "/usr/bin/false",
		"-confirm-included-usage", "-timeout", "1m", "-model", "bad model",
		"-task", "check flag", "-image", "/tmp/img", "-image-sha256", "abc",
		"-repo", "/tmp/repo", "-out", "/tmp/out.patch",
	}); err == nil {
		t.Fatal("expected invalid -model to be rejected for codex-subscription")
	}
	if err := run(t.Context(), []string{
		"run", "-agent", "mock", "-max-inference-requests", "5",
		"-task", "check flag", "-image", "/tmp/img", "-image-sha256", "abc",
		"-repo", "/tmp/repo", "-out", "/tmp/out.patch",
	}); err == nil {
		t.Fatal("expected -max-inference-requests to be rejected for non-subscription agent")
	}
	if err := run(t.Context(), []string{
		"run", "-agent", "codex-subscription", "-codex-bin", "/usr/bin/false",
		"-confirm-included-usage", "-timeout", "-1s",
		"-task", "check flag", "-image", "/tmp/img", "-image-sha256", "abc",
		"-repo", "/tmp/repo", "-out", "/tmp/out.patch",
	}); err == nil {
		t.Fatal("expected negative -timeout to be rejected")
	}
	if err := run(t.Context(), []string{
		"run", "-agent", "codex-subscription", "-codex-bin", "/usr/bin/false",
		"-confirm-included-usage", "-timeout", "2h",
		"-task", "check flag", "-image", "/tmp/img", "-image-sha256", "abc",
		"-repo", "/tmp/repo", "-out", filepath.Join(t.TempDir(), "out.patch"),
	}); err == nil || err.Error() == "codex-subscription requires -codex-bin, -confirm-included-usage, a private stdin token pipe, and -timeout of at most 3m" {
		t.Fatalf("unexpected error for -timeout 2h (should no longer enforce 3m cap): %v", err)
	}
}
