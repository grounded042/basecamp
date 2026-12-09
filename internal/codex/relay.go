package codex

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/job"
)

// The app-server requires a loopback WebSocket URL. This relay accepts one
// connection and copies opaque bytes to the worker's private executor.
type relay struct {
	listener net.Listener
	cancel   context.CancelFunc
	done     chan struct{}
}

func newRelay(ctx context.Context, session job.RemoteSession) (*relay, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	r := &relay{listener: listener, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		defer listener.Close()
		defer context.AfterFunc(ctx, func() { listener.Close() })()
		local, err := listener.Accept()
		if err != nil {
			if ctx.Err() == nil {
				execution.Detail(ctx, "Executor relay accept", err.Error())
			}
			return
		}
		defer local.Close()
		listener.Close()
		remote, err := session.Dial(ctx)
		if err != nil {
			execution.Detail(ctx, "Executor relay dial", err.Error())
			return
		}
		defer remote.Close()
		defer context.AfterFunc(ctx, func() { local.Close(); remote.Close() })()
		copied := make(chan error, 1)
		go func() {
			_, err := io.Copy(remote, local)
			local.Close()
			remote.Close()
			copied <- err
		}()
		_, err = io.Copy(local, remote)
		local.Close()
		remote.Close()
		for _, err := range []error{err, <-copied} {
			if ctx.Err() == nil && err != nil && !errors.Is(err, net.ErrClosed) {
				execution.Detail(ctx, "Executor relay", err.Error())
			}
		}
	}()
	return r, nil
}

func (r *relay) close() {
	r.cancel()
	<-r.done
}

// Check rejection at the guest's native WebSocket listener. The relay
// forwards no new client after the actual app-server connects.
func probeRejection(ctx context.Context, session job.RemoteSession, bearer string) error {
	conn, err := session.Dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if err := req.Write(conn); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 8<<10)), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		return errors.New("executor did not reject an absent or incorrect capability")
	}
	return nil
}
