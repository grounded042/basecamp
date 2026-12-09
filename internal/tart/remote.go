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

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/remotewire"
)

type remoteSession struct {
	socket   string
	logsDone chan struct{}
	stop     context.CancelFunc
	done     chan struct{}
	runErr   error // published by closing done
}

func (w *worker) StartRemote(ctx context.Context, req job.Request, verifier [sha256.Size]byte) (job.RemoteSession, error) {
	input := filepath.Join(w.dir, "request.raw")
	if err := createDisk(input, func(f *os.File) error {
		return remotewire.WriteRequest(ctx, execution.WorkFile{File: f}, req, verifier)
	}); err != nil {
		return nil, fmt.Errorf("stage remote source disk: %w", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	cmd, err := w.bootCommand(runCtx, input, "")
	if err != nil {
		cancel()
		return nil, err
	}
	s := &remoteSession{
		socket:   w.vmPath("control.sock"),
		logsDone: make(chan struct{}),
		stop:     cancel,
		done:     make(chan struct{}),
	}
	go func() {
		s.runErr = run(runCtx, cmd)
		close(s.done)
	}()
	boot, stopBoot := context.WithTimeout(ctx, 45*time.Second)
	logs, err := s.waitControl(boot, remotewire.Logs)
	stopBoot()
	if err != nil {
		close(s.logsDone)
		s.Close()
		return nil, fmt.Errorf("connect to streaming worker (requires matching executor image): %w", err)
	}
	go func() {
		defer close(s.logsDone)
		defer logs.Close()
		defer context.AfterFunc(runCtx, func() { logs.Close() })()
		out := execution.DiagnosticWriter(ctx, "Worker executor")
		defer out.Close()
		_, _ = io.Copy(out, logs)
	}()
	ready, err := s.waitControl(ctx, remotewire.Ready)
	if err != nil {
		s.Close()
		return nil, err
	}
	ready.Close()
	return s, nil
}

func (s *remoteSession) waitControl(ctx context.Context, op byte) (net.Conn, error) {
	for {
		conn, err := s.control(ctx, op)
		if err == nil {
			var reply [1]byte
			_, err = io.ReadFull(conn, reply[:])
			if err == nil && reply[0] == remotewire.OK {
				if err := conn.SetDeadline(time.Time{}); err == nil {
					return conn, nil
				}
			}
			conn.Close()
		}
		select {
		case <-s.done:
			return nil, errors.Join(errors.New("worker exited before executor was ready"), s.runErr)
		case <-ctx.Done():
			return nil, fmt.Errorf("wait for worker executor: %w", context.Cause(ctx))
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

func (s *remoteSession) Finish(ctx context.Context, out io.Writer) error {
	conn, err := s.control(ctx, remotewire.Finish)
	if err != nil {
		return fmt.Errorf("request worker patch: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	err = remotewire.ReadPatch(out, conn)
	if err != nil {
		return errors.Join(err, context.Cause(ctx))
	}
	select {
	case <-s.logsDone:
	case <-ctx.Done():
	}
	return context.Cause(ctx)
}

func (s *remoteSession) Close() {
	s.stop()
	<-s.done
	<-s.logsDone
}
