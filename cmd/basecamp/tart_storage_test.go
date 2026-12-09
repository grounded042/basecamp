package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/tart"
)

func TestStorageStatus(t *testing.T) {
	for _, name := range []string{"TART_HOME", "BASECAMP_TART_VOLUME_UUID", "BASECAMP_TART_WARN_FREE_GB", "BASECAMP_TART_MIN_FREE_GB"} {
		t.Setenv(name, "")
	}
	runner := projectRunner{}
	if got := runner.Diagnostics().TartStorage; got == nil || got.State != "temporary" {
		t.Fatalf("temporary storage status = %+v", got)
	}
	t.Setenv("TART_HOME", "/Volumes/basecamp-test-missing/tart")
	if got := runner.Diagnostics().TartStorage; got.State != "blocked" || !strings.Contains(got.Detail, "valid APFS Volume UUID") {
		t.Fatalf("invalid configuration status = %+v", got)
	}
	t.Setenv("BASECAMP_TART_VOLUME_UUID", "12345678-1234-abcd-1234-123456789abc")
	if got := runner.Diagnostics().TartStorage; got.State != "blocked" || got.Path != os.Getenv("TART_HOME") || !strings.Contains(got.Hint, "mounted") {
		t.Fatalf("missing storage status = %+v", got)
	}
}

func TestStoragePermissionStatusText(t *testing.T) {
	const home = "/Volumes/Basecamp/tart"
	err := &os.PathError{Op: "open", Path: home, Err: syscall.EPERM}
	storage := tartStorageStatus(home, "", err)
	status := control.Status{TartStorage: &storage}
	var out bytes.Buffer
	if err := formatStatusText(&out, status, nil, time.Time{}, operatorCommands{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Tart storage:", "blocked", home, "operation not permitted", "Removable Volumes"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status is missing %q:\n%s", want, &out)
		}
	}
}

func TestStandingStorageRefusalPrecedesAttempt(t *testing.T) {
	t.Setenv("TART_HOME", "/Volumes/basecamp-test-missing/tart")
	t.Setenv("BASECAMP_TART_VOLUME_UUID", "12345678-1234-abcd-1234-123456789abc")
	dir := t.TempDir()
	policy := standingPolicy{
		ExpiresAt: time.Now().Add(time.Hour), MaxAttempts: 1, IncludedUsageOnly: true,
	}
	var notice string
	ctx := tart.WithStorageNotice(t.Context(), func(message string) error {
		notice = message
		return nil
	})
	session := func(context.Context, string) (string, error) {
		t.Fatal("subscription was opened with missing Tart storage")
		return "", nil
	}
	err := policy.executeJob(ctx, dir, "Check storage", session, nil, standingExecution{})
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(notice, "external TART_HOME") {
		t.Fatalf("storage refusal = %v, notice = %q", err, notice)
	}
	if attempts, err := countAttempts(dir); err != nil || attempts != 0 {
		t.Fatalf("attempts after storage refusal = %d, %v", attempts, err)
	}
}
