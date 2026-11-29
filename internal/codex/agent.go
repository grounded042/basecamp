// Package codex implements a host app-server backed by one remote worker.
// This adapter only exposes the synthetic model profile.
package codex

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/remotewire"
)

var ErrDisconnect = errors.New("worker executor transport disconnected")

type Agent struct {
	Binary string

	// The live suite can interrupt the first authenticated inference request
	// and use a shorter turn deadline. CLI jobs use the default behavior.
	onFirstInference func(context.Context, func())
	turnTimeout      time.Duration
}

func (a Agent) Run(ctx context.Context, worker job.Worker, req job.Request) (_ []byte, err error) {
	remote, ok := worker.(job.RemoteWorker)
	if !ok {
		return nil, errors.New("Codex requires a worker with a private remote executor")
	}
	temp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return nil, err
	}
	home, err := os.MkdirTemp(temp, "basecamp-codex-")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(home)) }()
	if err := checkVersion(ctx, a.Binary, home); err != nil {
		return nil, err
	}
	token, key := randomHex(), "basecamp-synthetic-"+randomHex()
	session, err := remote.StartRemote(ctx, req, sha256.Sum256([]byte(token)))
	if err != nil {
		return nil, err
	}
	defer session.Close()

	for _, bearer := range []string{"", randomHex()} {
		if err := probeRejection(ctx, session, bearer); err != nil {
			return nil, fmt.Errorf("verify worker executor authentication: %w", err)
		}
	}
	link, err := newRelay(ctx, session)
	if err != nil {
		return nil, err
	}
	defer link.close()
	canary := filepath.Join(home, "host-only")
	const canaryContent = "synthetic host canary\n"
	if err := os.WriteFile(canary, []byte(canaryContent), 0o600); err != nil {
		return nil, err
	}
	model := &fixture{key: key, workspace: remotewire.Workspace, canary: canary}
	if a.onFirstInference != nil {
		model.first = func(ctx context.Context) { a.onFirstInference(ctx, link.close) }
	}
	modelAddr, closeModel, err := serveFixture(model)
	if err != nil {
		return nil, err
	}
	defer closeModel()
	execAddr := link.listener.Addr().String()
	if err := writeProfile(home, modelAddr, execAddr, token); err != nil {
		return nil, err
	}
	cmd := hostCommand(exec.Command("/usr/bin/sandbox-exec", "-p", sandboxPolicy(home, modelAddr, execAddr),
		a.Binary, "app-server", "--listen", "stdio://"), home, key)
	app, err := startRPC(cmd)
	if err != nil {
		return nil, err
	}
	safeCtx, stop := watchTransport(ctx, session.Done(), link.done)
	defer stop()
	turnTimeout := a.turnTimeout
	if turnTimeout == 0 {
		turnTimeout = 75 * time.Second
	}
	err = runTurn(safeCtx, app, req.Task, turnTimeout)
	if ctx.Err() == nil {
		select {
		case <-session.Done():
			err = errors.Join(err, ErrDisconnect)
		case <-link.done:
			err = errors.Join(err, ErrDisconnect)
		default:
		}
	}
	// Close the app-server before the worker snapshots its workspace.
	app.close()
	if contents, readErr := os.ReadFile(canary); readErr != nil || string(contents) != canaryContent {
		err = errors.Join(err, errors.New("host canary changed"))
	}
	if err != nil {
		return nil, errors.Join(err, model.failure())
	}
	if err := model.result(); err != nil {
		return nil, err
	}
	return session.Finish(ctx)
}

func randomHex() string {
	var value [32]byte
	rand.Read(value[:])
	return hex.EncodeToString(value[:])
}

func watchTransport(ctx context.Context, vm, link <-chan struct{}) (context.Context, context.CancelFunc) {
	watched, stop := context.WithCancelCause(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-vm:
			stop(ErrDisconnect)
		case <-link:
			stop(ErrDisconnect)
		case <-watched.Done():
		}
	}()
	return watched, func() {
		stop(context.Canceled)
		<-done
	}
}

func runTurn(ctx context.Context, app *rpc, task string, timeout time.Duration) error {
	setup, cancelSetup := context.WithTimeout(ctx, 20*time.Second)
	defer cancelSetup()
	if err := initialize(setup, app); err != nil {
		return err
	}
	workspace := remotewire.Workspace
	var info struct {
		CWD string `json:"cwd"`
	}
	if err := app.call(setup, "environment/info", map[string]string{"environmentId": "worker"}, &info); err != nil {
		return err
	}
	if info.CWD != "file://"+workspace {
		return errors.New("remote executor reported an unexpected workspace")
	}
	selection := []any{map[string]any{
		"environmentId": "worker", "cwd": workspace, "runtimeWorkspaceRoots": []string{workspace},
	}}
	var selected struct {
		CWD   string   `json:"cwd"`
		Roots []string `json:"runtimeWorkspaceRoots"`
		Model string   `json:"model"`
		From  string   `json:"modelProvider"`
		ID    struct {
			ID string `json:"id"`
		} `json:"thread"`
	}
	if err := app.call(setup, "thread/start", map[string]any{
		"cwd": workspace, "runtimeWorkspaceRoots": []string{workspace}, "environments": selection,
	}, &selected); err != nil {
		return err
	}
	if selected.ID.ID == "" || selected.CWD != workspace || !slices.Equal(selected.Roots, []string{workspace}) ||
		selected.Model != modelName || selected.From != providerName {
		return errors.New("app-server selected unexpected thread settings")
	}
	var statuses struct {
		Status string `json:"status"`
	}
	if err := app.call(setup, "environment/status", map[string]string{"environmentId": "local"}, &statuses); err != nil {
		return err
	}
	if statuses.Status != "unknown" {
		return errors.New("app-server exposes a local executor")
	}
	if err := app.call(setup, "environment/status", map[string]string{"environmentId": "worker"}, &statuses); err != nil {
		return err
	}
	if statuses.Status != "ready" {
		return errors.New("selected worker executor is not ready")
	}

	running, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	params := map[string]any{
		"threadId": selected.ID.ID,
		"input":    []any{map[string]any{"type": "text", "text": task, "textElements": []any{}}},
	}
	var started struct {
		Turn turn `json:"turn"`
	}
	if err := app.call(running, "turn/start", params, &started); err != nil {
		return err
	}
	if started.Turn.ID == "" {
		return errors.New("app-server returned no turn ID")
	}
	if err := app.waitTurn(running, selected.ID.ID, started.Turn.ID); err != nil {
		interrupt, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = app.call(interrupt, "turn/interrupt",
			map[string]string{"threadId": selected.ID.ID, "turnId": started.Turn.ID}, nil)
		return err
	}
	return nil
}

func initialize(ctx context.Context, app *rpc) error {
	client := map[string]any{
		"clientInfo":   map[string]string{"name": "basecamp", "version": "0.1.0"},
		"capabilities": map[string]bool{"experimentalApi": true},
	}
	if err := app.call(ctx, "initialize", client, nil); err != nil {
		return err
	}
	return app.send(ctx, "initialized", 0, nil)
}
