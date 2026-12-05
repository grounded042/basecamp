// Package job runs one bounded job and owns its worker's lifetime.
package job

import "context"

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
