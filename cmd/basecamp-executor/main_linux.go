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
	control, stopControl := context.WithCancel(context.Background())
	defer stopControl()
	ifaces, err := os.ReadDir("/sys/class/net")
	if err != nil || len(ifaces) != 1 || ifaces[0].Name() != "lo" {
		return errors.New("worker has an unexpected network interface")
	}
	listener, err := vsock.Listen()
	if err != nil {
		return err
	}
	logs, finish := make(chan *os.File), make(chan *os.File)
	workspaceReady := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() { serverDone <- serve(control, listener, workspaceReady, logs, finish) }()
	var diagnostic *os.File
	select {
	case diagnostic = <-logs:
	case err := <-serverDone:
		return err
	}
	defer diagnostic.Close()
	defer func() {
		if resultErr != nil {
			fmt.Fprintln(diagnostic, resultErr)
		}
	}()

	request, err := os.Open("/dev/vdb")
	if err != nil {
		return err
	}
	defer request.Close()
	req, verifier, err := remotewire.ReadRequest(request)
	if err != nil {
		return err
	}
	repo, err := guestrepo.Restore(control, git, remotewire.Workspace, req.Source)
	if err != nil {
		return err
	}
	home := filepath.Join(filepath.Dir(remotewire.Workspace), "executor-home")
	if err := os.Mkdir(home, 0o700); err != nil {
		return err
	}

	procCtx, stop := context.WithCancel(control)
	defer stop()
	cmd := exec.CommandContext(procCtx, executor, "--listen", "ws://"+endpoint,
		"--ws-auth", "capability-token", "--ws-token-sha256", hex.EncodeToString(verifier[:]))
	cmd.Env = []string{
		"HOME=" + home, "CODEX_HOME=" + home, "SHELL=" + shell,
		"PATH=/run/current-system/sw/bin:/usr/bin:/bin",
		// Go needs writable caches outside the exported workspace and must
		// use the toolchain and dependencies already available in the VM.
		"GOCACHE=/tmp/basecamp-go-build", "GOPATH=/tmp/basecamp-go",
		"GOTOOLCHAIN=local", "GOPROXY=off",
	}
	cmd.Dir = repo.Workspace
	cmd.Stdout, cmd.Stderr = diagnostic, diagnostic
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

	if err := ready(control, exited); err != nil {
		if errors.Is(err, errStartupExit) {
			return errors.Join(err, exitErr)
		}
		return err
	}
	close(workspaceReady)
	var result *os.File
	select {
	case result = <-finish:
	case <-exited:
		return errors.Join(errors.New("executor exited before export"), exitErr)
	case err := <-serverDone:
		return err
	}
	defer result.Close()
	stop()
	<-exited

	if _, err := repo.Git(control, 4096, nil, "add", "--all", "--", "."); err != nil {
		return err
	}
	patch := remotewire.PatchWriter{Writer: result}
	if err := repo.Export(control, patch); err != nil {
		return err
	}
	return patch.Complete()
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

func serve(ctx context.Context, listener *os.File, ready <-chan struct{}, logs, finish chan<- *os.File) error {
	defer listener.Close()
	defer context.AfterFunc(ctx, func() { listener.Close() })()
	slots := make(chan struct{}, 4)
	var clients sync.WaitGroup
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
			if !serveConn(ctx, conn, ready, logs, finish) {
				conn.Close()
			}
		})
	}
}

func serveConn(ctx context.Context, conn *os.File, ready <-chan struct{}, logs, finish chan<- *os.File) bool {
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var op [1]byte
	if _, err := io.ReadFull(conn, op[:]); err != nil {
		return false
	}
	_ = conn.SetReadDeadline(time.Time{})
	switch op[0] {
	case remotewire.Logs:
		if _, err := conn.Write([]byte{remotewire.OK}); err == nil {
			select {
			case logs <- conn:
				return true
			case <-ctx.Done():
			}
		}
	case remotewire.Ready:
		select {
		case <-ready:
			_, _ = conn.Write([]byte{remotewire.OK})
		default:
		}
	case remotewire.Stream:
		relay(ctx, conn)
	case remotewire.Finish:
		select {
		case finish <- conn:
			return true
		case <-ctx.Done():
		}
	}
	return false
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
