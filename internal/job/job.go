// Package job runs one bounded job and owns its worker's lifetime.
package job

import (
	"context"
	"errors"
	"fmt"
	"time"
)

type Source struct {
	Tree string
	Pack []byte
}

type Request struct {
	Source Source
	Task   string
}

type Worker interface {
	Destroy(context.Context) error
}

type Provisioner interface {
	// A partially provisioned worker must be returned alongside any error so
	// the runner can attempt cleanup.
	Provision(context.Context) (Worker, error)
}

type Agent interface {
	Run(context.Context, Worker, Request) ([]byte, error)
}

func Run(ctx context.Context, provisioner Provisioner, agent Agent, request Request) (patch []byte, err error) {
	worker, err := provisioner.Provision(ctx)
	if worker != nil {
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
			defer cancel()
			if cleanupErr := worker.Destroy(cleanup); cleanupErr != nil {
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
	if err != nil {
		return nil, fmt.Errorf("provision worker: %w", err)
	}
	if worker == nil {
		return nil, errors.New("provisioner returned no worker")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	patch, err = agent.Run(ctx, worker, request)
	if err != nil {
		return nil, fmt.Errorf("run agent: %w", err)
	}
	return patch, nil
}
