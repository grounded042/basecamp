package tart

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/remotewire"
)

type remoteSession struct {
	socket string
	result string
	stop   context.CancelFunc
	done   chan struct{}
	runErr error // published by closing done
}

func (w *worker) StartRemote(ctx context.Context, req job.Request, verifier [sha256.Size]byte) (job.RemoteSession, error) {
	input := filepath.Join(w.dir, "request.raw")
	result := filepath.Join(w.dir, "result.raw")
	if err := createDisk(input, func(f *os.File) error { return remotewire.WriteRequest(f, req, verifier) }); err != nil {
		return nil, fmt.Errorf("stage remote source disk: %w", err)
	}
	if err := createDisk(result, func(f *os.File) error { return f.Truncate(diskio.ResultSize + diskio.DiagnosticSize) }); err != nil {
		return nil, fmt.Errorf("stage result disk: %w", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	cmd, err := w.bootCommand(runCtx, input, result)
	if err != nil {
		cancel()
		return nil, err
	}
	s := &remoteSession{
		socket: w.vmPath("control.sock"),
		result: result,
		stop:   cancel,
		done:   make(chan struct{}),
	}
	go func() {
		s.runErr = run(runCtx, cmd)
		if f, err := os.Open(s.result); err == nil {
			execution.Detail(ctx, "Worker executor", diskio.ReadDiagnostic(f))
			f.Close()
		}
		close(s.done)
	}()
	if err := s.waitReady(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *remoteSession) waitReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	for {
		conn, err := s.control(ctx, remotewire.Ready)
		if err == nil {
			var reply [1]byte
			_, err = io.ReadFull(conn, reply[:])
			conn.Close()
			if err == nil && reply[0] == remotewire.OK {
				return nil
			}
		}
		select {
		case <-s.done:
			return errors.Join(errors.New("worker exited before executor was ready"), s.runErr)
		case <-ctx.Done():
			return fmt.Errorf("wait for worker executor: %w", ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (s *remoteSession) control(ctx context.Context, op byte) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", s.socket)
	if err != nil {
		return nil, err
	}
	err = conn.SetDeadline(time.Now().Add(time.Second))
	if err == nil {
		_, err = conn.Write([]byte{op})
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (s *remoteSession) Dial(ctx context.Context) (net.Conn, error) {
	conn, err := s.control(ctx, remotewire.Stream)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (s *remoteSession) Done() <-chan struct{} { return s.done }

func (s *remoteSession) Finish(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	conn, err := s.control(ctx, remotewire.Finish)
	if err != nil {
		return nil, fmt.Errorf("request worker patch: %w", err)
	}
	defer conn.Close()
	select {
	case <-s.done:
		if s.runErr != nil {
			return nil, s.runErr
		}
		return readPatch(s.result)
	case <-ctx.Done():
		return nil, fmt.Errorf("wait for worker patch: %w", ctx.Err())
	}
}

func (s *remoteSession) Close() {
	s.stop()
	<-s.done
}
