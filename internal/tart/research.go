package tart

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/research"
)

type Research struct {
	Plan        research.Plan
	Connections int
	Tunnel      func(context.Context, net.Conn) error
}

func (r Research) Run(ctx context.Context, vm job.Worker, _ job.Request) ([]byte, error) {
	w, ok := vm.(*worker)
	if !ok || r.Connections < 1 || r.Connections > 4 || r.Tunnel == nil {
		return nil, errors.New("invalid public research worker or relay")
	}
	input := filepath.Join(w.dir, "research.raw")
	output := filepath.Join(w.dir, "report.raw")
	if err := createDisk(input, func(f *os.File) error { return research.Write(f, r.Plan) }); err != nil {
		return nil, err
	}
	if err := createDisk(output, func(f *os.File) error { return f.Truncate(research.DiskSize) }); err != nil {
		return nil, err
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	control := remoteSession{socket: filepath.Join(w.dir, "tart", "vms", vmName, "control.sock")}
	var relays sync.WaitGroup
	for range r.Connections {
		relays.Go(func() {
			if err := r.relay(ctx, &control); err != nil && ctx.Err() == nil {
				stop(err)
			}
		})
	}
	err := w.bootOffline(ctx, input, output)
	cause := context.Cause(ctx)
	stop(nil)
	relays.Wait()
	if err := errors.Join(cause, err); err != nil {
		return nil, err
	}
	f, err := os.Open(output)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data := make([]byte, research.DiskSize)
	_, err = io.ReadFull(f, data)
	return data, err
}

func (r Research) relay(ctx context.Context, control *remoteSession) error {
	for ctx.Err() == nil {
		stream, err := control.control(ctx, research.ProxyOp)
		if err == nil {
			stop := context.AfterFunc(ctx, func() { stream.Close() })
			err := stream.SetDeadline(time.Time{})
			var ready [1]byte
			if err == nil {
				_, err = io.ReadFull(stream, ready[:])
			}
			if err == nil && ready[0] == research.Paired {
				err = r.Tunnel(ctx, stream)
				stop()
				stream.Close()
				if err != nil {
					return fmt.Errorf("research egress relay: %w", err)
				}
				continue
			}
			stop()
			stream.Close()
		}
		select {
		case <-ctx.Done():
		case <-time.After(150 * time.Millisecond):
		}
	}
	return ctx.Err()
}
