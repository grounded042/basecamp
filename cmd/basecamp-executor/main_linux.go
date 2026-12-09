// basecamp-executor serves one authenticated executor inside the offline worker.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/guestrepo"
	"github.com/grounded042/basecamp/internal/remotewire"
	"github.com/grounded042/basecamp/internal/vsock"
)

const endpoint = "127.0.0.1:43191"

func main() {
	if runtime.GOARCH != "arm64" || os.Geteuid() == 0 || len(os.Args) != 4 {
		os.Exit(1)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintln(os.Stderr, "basecamp executor:", err)
		os.Exit(1)
	}
}

func run(git, executor, shell string) (resultErr error) {
	// The trusted host owns task duration, cancellation, and VM teardown.
	// The host also owns restore and export deadlines because it can tear
	// down the VM if either operation gets stuck.
	ctx := context.Background()
	ifaces, err := os.ReadDir("/sys/class/net")
	if err != nil || len(ifaces) != 1 || ifaces[0].Name() != "lo" {
		return errors.New("worker has an unexpected network interface")
	}

	request, err := os.Open("/dev/vdb")
	if err != nil {
		return err
	}
	req, verifier, err := remotewire.ReadRequest(request)
	request.Close()
	if err != nil {
		return err
	}
	result, err := os.OpenFile("/dev/vdc", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer result.Close()
	var stderr execution.Stderr
	defer func() {
		message := stderr.String()
		if resultErr != nil {
			message = resultErr.Error() + "\n" + message
		}
		if message != "" && diskio.WriteDiagnostic(result, message) == nil {
			_ = result.Sync()
		}
	}()
	repo, err := guestrepo.Restore(ctx, git, remotewire.Workspace, req.Source)
	if err != nil {
		return err
	}
	home := filepath.Join(filepath.Dir(remotewire.Workspace), "executor-home")
	if err := os.Mkdir(home, 0o700); err != nil {
		return err
	}

	procCtx, stop := context.WithCancel(ctx)
	defer stop()
	cmd := exec.CommandContext(procCtx, executor, "--listen", "ws://"+endpoint,
		"--ws-auth", "capability-token", "--ws-token-sha256", hex.EncodeToString(verifier[:]))
	cmd.Env = []string{
		"HOME=" + home, "CODEX_HOME=" + home, "SHELL=" + shell,
		"PATH=/run/current-system/sw/bin:/usr/bin:/bin",
	}
	cmd.Dir = repo.Workspace
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := make(chan struct{})
	var exitErr error
	go func() {
		exitErr = cmd.Wait()
		close(exited)
	}()
	defer func() {
		stop()
		<-exited
	}()

	if err := ready(ctx, exited); err != nil {
		if errors.Is(err, errStartupExit) {
			return errors.Join(err, exitErr)
		}
		return err
	}
	listener, err := vsock.Listen()
	if err != nil {
		return err
	}
	finished := make(chan struct{})
	control, stopControl := context.WithCancel(ctx)
	defer stopControl()
	serverDone := make(chan error, 1)
	go func() { serverDone <- serve(control, listener, finished) }()
	select {
	case <-finished:
		stopControl()
		if err := <-serverDone; err != nil {
			return err
		}
	case <-exited:
		return errors.Join(errors.New("executor exited before export"), exitErr)
	case err := <-serverDone:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
	stop()
	<-exited

	if _, err := repo.Git(ctx, 4096, nil, "add", "--all", "--", "."); err != nil {
		return err
	}
	patch, err := repo.Diff(ctx, diskio.MaxPatch)
	if err != nil {
		return err
	}
	if len(patch) == 0 {
		return errors.New("worker finished without a staged change")
	}
	if err := diskio.WriteResult(result, patch, 0); err != nil {
		return err
	}
	return result.Sync()
}

var errStartupExit = errors.New("executor exited during startup")

func ready(ctx context.Context, exited <-chan struct{}) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		conn, err := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(ctx, "tcp4", endpoint)
		if err == nil {
			conn.Close()
			return nil
		}
		select {
		case <-exited:
			return errStartupExit
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func serve(ctx context.Context, listener *os.File, finished chan struct{}) error {
	defer listener.Close()
	defer context.AfterFunc(ctx, func() { listener.Close() })()
	slots := make(chan struct{}, 4)
	var clients sync.WaitGroup
	var finishOnce sync.Once
	defer clients.Wait()
	for {
		conn, err := vsock.AcceptHost(listener)
		if errors.Is(err, vsock.ErrNonHost) {
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		clients.Go(func() {
			defer func() { <-slots }()
			defer conn.Close()
			defer context.AfterFunc(ctx, func() { conn.Close() })()
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			var operation [1]byte
			if _, err := io.ReadFull(conn, operation[:]); err != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Time{})
			switch operation[0] {
			case remotewire.Ready:
				_, _ = conn.Write([]byte{remotewire.OK})
			case remotewire.Stream:
				relay(ctx, conn)
			case remotewire.Finish:
				finishOnce.Do(func() { close(finished) })
			}
		})
	}
}

func relay(ctx context.Context, guest *os.File) {
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", endpoint)
	if err != nil {
		return
	}
	defer conn.Close()
	copied := make(chan struct{})
	go func() {
		_, _ = io.Copy(conn, guest)
		guest.Close()
		conn.Close()
		close(copied)
	}()
	_, _ = io.Copy(guest, conn)
	guest.Close()
	conn.Close()
	<-copied
}
