package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/tart"
)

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
