package job

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
)

// RemoteWorker is an optional worker capability for agents with a separate
// host controller and in-worker executor.
type RemoteWorker interface {
	StartRemote(context.Context, Request, [sha256.Size]byte) (RemoteSession, error)
}

// RemoteSession exposes one private executor and the existing artifact path.
type RemoteSession interface {
	Dial(context.Context) (net.Conn, error)
	Done() <-chan struct{}
	Finish(context.Context, io.Writer) error
	Close()
}
