package job

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
)

type provisionFunc func(context.Context) (Worker, error)

func (f provisionFunc) Provision(ctx context.Context) (Worker, error) { return f(ctx) }

type destroyFunc func(context.Context) error

func (f destroyFunc) Destroy(ctx context.Context) error { return f(ctx) }

type agentFunc func(context.Context, Worker, Request) ([]byte, error)

func (f agentFunc) Run(ctx context.Context, w Worker, req Request) ([]byte, error) {
	return f(ctx, w, req)
}

func TestRunOwnsWorkerLifetime(t *testing.T) {
	provisionErr := errors.New("partial provision")
	agentErr := errors.New("agent failed")
	cleanupErr := errors.New("cleanup failed")
	for _, tt := range []struct {
		name                      string
		provision, agent, cleanup error
		cancel, timeout           bool
		want                      error
	}{
		{name: "success"},
		{name: "partial provision", provision: provisionErr, want: provisionErr},
		{name: "agent failure", agent: agentErr, want: agentErr},
		{name: "cleanup failure", agent: agentErr, cleanup: cleanupErr, want: agentErr},
		{name: "no artifact after cleanup failure", cleanup: cleanupErr, want: cleanupErr},
		{name: "cancellation", cancel: true, want: context.Canceled},
		{name: "deadline", timeout: true, want: context.DeadlineExceeded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var cleaned, agentRan bool
			provisioner := provisionFunc(func(context.Context) (Worker, error) {
				return destroyFunc(func(cleanupCtx context.Context) error {
					cleaned = true
					if cleanupCtx.Err() != nil {
						t.Fatal("cleanup inherited cancellation")
					}
					if _, ok := cleanupCtx.Deadline(); !ok {
						t.Fatal("cleanup is unbounded")
					}
					return tt.cleanup
				}), tt.provision
			})
			if tt.timeout {
				deadline, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer stop()
				ctx = deadline
			}
			agent := agentFunc(func(got context.Context, _ Worker, req Request) ([]byte, error) {
				agentRan = true
				if req.Task != "fixture task" {
					t.Fatalf("wrong task: %q", req.Task)
				}
				if tt.cancel {
					cancel()
					return nil, got.Err()
				}
				return []byte("patch"), tt.agent
			})
			patch, err := Run(ctx, provisioner, agent, Request{Task: "fixture task"})
			if !cleaned || agentRan != (tt.provision == nil && !tt.timeout) || !errors.Is(err, tt.want) || (tt.cleanup != nil && !errors.Is(err, tt.cleanup)) {
				t.Fatalf("cleaned=%t agentRan=%t err=%v", cleaned, agentRan, err)
			}
			if (tt.want == nil && string(patch) != "patch") || (tt.want != nil && patch != nil) {
				t.Fatalf("unexpected patch %q", patch)
			}
		})
	}
}

func TestProvisionFailureAndCleanupAreBothRecorded(t *testing.T) {
	var events []execution.Event
	ctx := execution.WithObserver(t.Context(), func(e execution.Event) error {
		events = append(events, e)
		return nil
	})
	provision := provisionFunc(func(context.Context) (Worker, error) {
		return destroyFunc(func(context.Context) error { return errors.New("cleanup-canary") }), errors.New("provision-canary")
	})
	_, err := Run(ctx, provision, nil, Request{})
	if err == nil || len(events) != 4 ||
		events[1].Stage != execution.Provision || events[1].Reason != execution.ProvisionFailed ||
		events[3].Stage != execution.WorkerCleanup || events[3].Reason != execution.CleanupFailed {
		t.Fatalf("missing failure and cleanup evidence: %v", events)
	}
}
