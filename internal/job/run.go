package job

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
)

func Run(ctx context.Context, provisioner Provisioner, agent Agent, request Request) (patch []byte, err error) {
	if err := execution.Mark(ctx, execution.Provision, execution.Started); err != nil {
		return nil, err
	}
	worker, err := provisioner.Provision(ctx)
	if worker != nil {
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
			defer cancel()
			_ = execution.Mark(cleanup, execution.WorkerCleanup, execution.Started)
			if cleanupErr := execution.Finish(cleanup, execution.WorkerCleanup, execution.CleanupFailed, worker.Destroy(cleanup)); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("destroy worker: %w", cleanupErr))
			}
			if err == nil {
				err = ctx.Err()
			}
			if err != nil {
				patch = nil
			}
		}()
	}
	if err == nil && worker == nil {
		err = errors.New("provisioner returned no worker")
	}
	if err := execution.Finish(ctx, execution.Provision, execution.ProvisionFailed, errors.Join(err, ctx.Err())); err != nil {
		return nil, fmt.Errorf("provision worker: %w", err)
	}
	patch, err = agent.Run(ctx, worker, request)
	if err != nil {
		return nil, fmt.Errorf("run agent: %w", err)
	}
	return patch, nil
}
