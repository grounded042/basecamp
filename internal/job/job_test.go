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

func TestProvisioningDoesNotConsumeTaskDurationLimit(t *testing.T) {
	// Provisioning takes longer than the explicit TaskTimeout; agent execution
	// must still receive the full TaskTimeout after provisioning completes.
	provisioner := provisionFunc(func(provCtx context.Context) (Worker, error) {
		if _, hasDeadline := provCtx.Deadline(); !hasDeadline {
			t.Error("provisioning context must remain bounded")
		}
		time.Sleep(80 * time.Millisecond)
		return destroyFunc(func(context.Context) error { return nil }), nil
	})
	agent := agentFunc(func(agentCtx context.Context, _ Worker, _ Request) ([]byte, error) {
		select {
		case <-agentCtx.Done():
			return nil, context.Cause(agentCtx)
		case <-time.After(30 * time.Millisecond):
			return []byte("patch-ok"), nil
		}
	})
	patch, err := RunWithOptions(t.Context(), provisioner, agent, Request{Task: "long provision"}, Options{
		ProvisionTimeout: 2 * time.Second,
		TaskTimeout:      65 * time.Millisecond,
	})
	if err != nil || string(patch) != "patch-ok" {
		t.Fatalf("provisioning consumed task duration limit: patch=%q err=%v", patch, err)
	}

	// Verify explicit TaskTimeout IS enforced when agent exceeds it after provisioning.
	var events []execution.Event
	ctx := execution.WithObserver(t.Context(), func(e execution.Event) error {
		events = append(events, e)
		return nil
	})
	slowAgent := agentFunc(func(agentCtx context.Context, _ Worker, _ Request) ([]byte, error) {
		<-agentCtx.Done()
		cause := context.Cause(agentCtx)
		return nil, execution.Finish(agentCtx, execution.Turn, execution.TurnFailed, cause)
	})
	var cleaned bool
	cleanedProvisioner := provisionFunc(func(context.Context) (Worker, error) {
		time.Sleep(60 * time.Millisecond)
		return destroyFunc(func(context.Context) error {
			cleaned = true
			return nil
		}), nil
	})
	patch, err = RunWithOptions(ctx, cleanedProvisioner, slowAgent, Request{Task: "exceed explicit limit"}, Options{
		ProvisionTimeout: 2 * time.Second,
		TaskTimeout:      40 * time.Millisecond,
	})
	if patch != nil || !cleaned || !errors.Is(err, execution.ErrTaskDurationLimit) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected explicit task duration limit failure with cleanup: patch=%q cleaned=%t err=%v", patch, cleaned, err)
	}
	foundLimit := false
	for _, ev := range events {
		if ev.Stage == execution.Turn && ev.Outcome == execution.Failed && ev.Reason == execution.TaskDurationLimit {
			foundLimit = true
		}
	}
	if !foundLimit {
		t.Fatalf("missing durable owner_task_duration_limit_reached event: %v", events)
	}
}

func TestJobRunWithoutTaskTimeoutHasNoArbitraryDeadline(t *testing.T) {
	var provHasDeadline, agentHasDeadline bool
	provisioner := provisionFunc(func(provCtx context.Context) (Worker, error) {
		_, provHasDeadline = provCtx.Deadline()
		return destroyFunc(func(context.Context) error { return nil }), nil
	})
	agent := agentFunc(func(agentCtx context.Context, _ Worker, _ Request) ([]byte, error) {
		_, agentHasDeadline = agentCtx.Deadline()
		return []byte("patch"), nil
	})
	if _, err := Run(context.Background(), provisioner, agent, Request{Task: "unbounded"}); err != nil {
		t.Fatal(err)
	}
	if !provHasDeadline || agentHasDeadline {
		t.Fatalf("provHasDeadline=%t (want true), agentHasDeadline=%t (want false)", provHasDeadline, agentHasDeadline)
	}
}

func TestBoundedStartupAndCleanupFailures(t *testing.T) {
	t.Run("bounded provisioning timeout triggers cleanup", func(t *testing.T) {
		var events []execution.Event
		ctx := execution.WithObserver(t.Context(), func(e execution.Event) error {
			events = append(events, e)
			return nil
		})
		var cleaned bool
		provisioner := provisionFunc(func(provCtx context.Context) (Worker, error) {
			<-provCtx.Done()
			return destroyFunc(func(cleanupCtx context.Context) error {
				if cleanupCtx.Err() != nil {
					t.Error("cleanup inherited provisioning timeout")
				}
				cleaned = true
				return nil
			}), provCtx.Err()
		})
		patch, err := RunWithOptions(ctx, provisioner, nil, Request{}, Options{ProvisionTimeout: 30 * time.Millisecond})
		if patch != nil || !cleaned || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected bounded provision timeout with cleanup: patch=%q cleaned=%t err=%v", patch, cleaned, err)
		}
		if len(events) < 4 || events[1].Stage != execution.Provision || events[1].Reason != execution.TimedOut ||
			events[3].Stage != execution.WorkerCleanup || events[3].Outcome != execution.Passed {
			t.Fatalf("unexpected startup timeout evidence: %v", events)
		}
	})

	t.Run("bounded cleanup timeout withholds patch", func(t *testing.T) {
		var events []execution.Event
		ctx := execution.WithObserver(t.Context(), func(e execution.Event) error {
			events = append(events, e)
			return nil
		})
		provisioner := provisionFunc(func(context.Context) (Worker, error) {
			return destroyFunc(func(cleanupCtx context.Context) error {
				<-cleanupCtx.Done()
				return cleanupCtx.Err()
			}), nil
		})
		agent := agentFunc(func(context.Context, Worker, Request) ([]byte, error) {
			return []byte("patch"), nil
		})
		patch, err := RunWithOptions(ctx, provisioner, agent, Request{}, Options{CleanupTimeout: 30 * time.Millisecond})
		if patch != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected bounded cleanup timeout withholding patch: patch=%q err=%v", patch, err)
		}
		last := events[len(events)-1]
		if last.Stage != execution.WorkerCleanup || last.Outcome != execution.Failed || last.Reason != execution.TimedOut {
			t.Fatalf("unexpected cleanup timeout evidence: %v", events)
		}
	})
}
