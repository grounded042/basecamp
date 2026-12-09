package job

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
)

const (
	// DefaultCleanupTimeout bounds post-job VM deletion after completion,
	// failure, or cancellation.
	DefaultCleanupTimeout = 45 * time.Second
)

// Options configures bounded startup/cleanup safeguards and an optional
// owner-configured task duration limit applied after worker provisioning.
type Options struct {
	ProvisionTimeout time.Duration
	CleanupTimeout   time.Duration
	TaskTimeout      time.Duration
	// Output receives streamed output when the agent supports it. Callers
	// own the destination and discard partial output on failure.
	Output io.Writer
}

func Run(ctx context.Context, provisioner Provisioner, agent Agent, request Request) ([]byte, error) {
	return RunWithOptions(ctx, provisioner, agent, request, Options{})
}

func RunWithOptions(ctx context.Context, provisioner Provisioner, agent Agent, request Request, opts Options) (patch []byte, err error) {
	cleanupTimeout := opts.CleanupTimeout
	if cleanupTimeout <= 0 {
		cleanupTimeout = DefaultCleanupTimeout
	}
	if err := execution.Mark(ctx, execution.Provision, execution.Started); err != nil {
		return nil, err
	}
	provCtx, stopProv := ctx, func() {}
	if opts.ProvisionTimeout > 0 {
		provCtx, stopProv = context.WithTimeout(ctx, opts.ProvisionTimeout)
	}
	worker, err := provisioner.Provision(provCtx)
	provCause := context.Cause(provCtx)
	stopProv()
	if worker != nil {
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			defer cancel()
			_ = execution.Mark(cleanup, execution.WorkerCleanup, execution.Started)
			if cleanupErr := execution.Finish(cleanup, execution.WorkerCleanup, execution.CleanupFailed, worker.Destroy(cleanup)); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("destroy worker: %w", cleanupErr))
			}
			if err == nil {
				err = context.Cause(ctx)
			}
			if err != nil {
				patch = nil
			}
		}()
	}
	if err == nil && worker == nil {
		err = errors.New("provisioner returned no worker")
	}
	if provCause != nil {
		if err == nil {
			err = provCause
		} else if !errors.Is(err, provCause) {
			err = errors.Join(err, provCause)
		}
	}
	if err := execution.Finish(ctx, execution.Provision, execution.ProvisionFailed, err); err != nil {
		return nil, fmt.Errorf("provision worker: %w", err)
	}
	agentCtx := ctx
	var stopAgent context.CancelFunc
	if opts.TaskTimeout > 0 {
		agentCtx, stopAgent = context.WithTimeoutCause(ctx, opts.TaskTimeout, execution.ErrTaskDurationLimit)
		defer stopAgent()
	}
	if streaming, ok := agent.(interface {
		RunTo(context.Context, Worker, Request, io.Writer) error
	}); ok && opts.Output != nil {
		err = streaming.RunTo(agentCtx, worker, request, opts.Output)
	} else {
		patch, err = agent.Run(agentCtx, worker, request)
		if err == nil && opts.Output != nil {
			_, err = opts.Output.Write(patch)
			patch = nil
		}
	}
	if err == nil && agentCtx.Err() != nil {
		err = context.Cause(agentCtx)
	}
	if err != nil {
		return nil, fmt.Errorf("run agent: %w", err)
	}
	return patch, nil
}
