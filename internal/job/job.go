// Package job runs one bounded job and owns its worker's lifetime.
package job

import (
	"context"
	"io"
)

type Source struct {
	Tree string
	Pack []byte
	// Stream writes the committed pack directly into its destination.
	Stream func(context.Context, io.Writer) error
}

func (s Source) WritePack(ctx context.Context, out io.Writer) error {
	if s.Stream != nil {
		return s.Stream(ctx, out)
	}
	_, err := out.Write(s.Pack)
	return err
}

func SourceFromReader(tree string, pack io.Reader) Source {
	return Source{Tree: tree, Stream: func(_ context.Context, out io.Writer) error {
		_, err := io.Copy(out, pack)
		return err
	}}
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
