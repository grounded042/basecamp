// Package codex implements a host app-server backed by one remote worker.
package codex

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/remotewire"
)

var ErrDisconnect = errors.New("worker executor transport disconnected")

type Agent struct {
	Binary       string
	subscription *subscription
	reviewOnly   bool

	// The live suite can interrupt the first authenticated inference request
	// and use a shorter turn deadline. CLI jobs use the default behavior.
	onFirstInference func(context.Context, func())
	turnTimeout      time.Duration
	onExecutor       func(string, job.RemoteSession)
}

// ForReview selects read-only worker tools and returns only the final message.
func (a Agent) ForReview() Agent {
	a.reviewOnly = true
	return a
}

func (a Agent) Run(ctx context.Context, worker job.Worker, req job.Request) ([]byte, error) {
	var out bytes.Buffer
	if err := a.RunTo(ctx, worker, req, &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (a Agent) RunTo(ctx context.Context, worker job.Worker, req job.Request, out io.Writer) (err error) {
	if err := execution.Mark(ctx, execution.Executor, execution.Started); err != nil {
		return err
	}
	stage, reason := execution.Executor, execution.ExecutorFailed
	var home string
	defer func() {
		if err != nil {
			execution.Detail(ctx, "Codex", err.Error())
			err = execution.Finish(ctx, stage, reason, err)
		}
		if home != "" {
			err = errors.Join(err, execution.Finish(ctx, execution.AgentCleanup, execution.CleanupFailed, os.RemoveAll(home)))
		}
	}()
	remote, ok := worker.(job.RemoteWorker)
	if !ok {
		return errors.New("Codex requires a worker with a private remote executor")
	}
	temp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return err
	}
	home, err = os.MkdirTemp(temp, "basecamp-codex-")
	if err != nil {
		return err
	}
	var strictBinary string
	if a.subscription != nil {
		strictBinary, err = filepath.EvalSymlinks(a.Binary)
		if err != nil || !filepath.IsAbs(strictBinary) {
			return errors.New("subscription requires an absolute path to the reviewed Codex executable")
		}
		a.Binary = strictBinary
	}
	if err := checkVersion(ctx, a.Binary, home, strictBinary != ""); err != nil {
		return err
	}
	token := randomHex()
	ctx = execution.WithDiagnosticSecrets(ctx, token)
	session, err := remote.StartRemote(ctx, req, sha256.Sum256([]byte(token)))
	if err != nil {
		return err
	}
	defer session.Close()
	if a.onExecutor != nil {
		a.onExecutor(token, session)
	}

	link, err := newRelay(ctx, session)
	if err != nil {
		return err
	}
	defer link.close()
	safeCtx, stop := watchTransport(ctx, session.Done(), link.done)
	defer stop()
	canary := filepath.Join(home, "host-only")
	const canaryContent = "synthetic host canary\n"
	if err := os.WriteFile(canary, []byte(canaryContent), 0o600); err != nil {
		return err
	}
	execAddr := link.listener.Addr().String()
	var key, modelAddr, localSubToken string
	var checkResult func() error
	if a.subscription != nil {
		if err := validateSubscriptionModel(a.subscription.model); err != nil {
			return err
		}
		gate, baseURL, closeGate, err := a.subscription.startInference(safeCtx)
		if err != nil {
			return err
		}
		defer closeGate()
		modelAddr = gate.host
		localSubToken = gate.localToken
		checkResult = func() error {
			closeGate()
			return gate.result(a.subscription.audit)
		}
		bundle, err := bundledCatalog(safeCtx, a.Binary, home)
		if err != nil {
			return err
		}
		if err := a.subscription.writeProfile(home, baseURL, execAddr, token, bundle, a.reviewOnly); err != nil {
			return err
		}
	} else {
		if a.reviewOnly {
			return errors.New("review requires the standing subscription adapter")
		}
		key = "basecamp-synthetic-" + randomHex()
		fixture := &fixture{key: key, workspace: remotewire.Workspace, canary: canary}
		if a.onFirstInference != nil {
			fixture.first = func(ctx context.Context) { a.onFirstInference(ctx, link.close) }
		}
		addr, closeModel, err := serveFixture(fixture)
		if err != nil {
			return err
		}
		defer closeModel()
		modelAddr = addr
		checkResult = fixture.result
		if err := writeProfile(home, modelAddr, execAddr, token); err != nil {
			return err
		}
	}
	cmd := hostCommand(exec.Command("/usr/bin/sandbox-exec", "-p", sandbox(home, strictBinary, modelAddr, execAddr),
		a.Binary, "app-server", "--listen", "stdio://"), home, key)
	if a.subscription != nil {
		cmd.Env = append(cmd.Env, subscriptionTokenEnv+"="+localSubToken)
	}
	app, err := startRPC(ctx, cmd, token, localSubToken, key)
	if err != nil {
		return err
	}
	if a.reviewOnly {
		app.review = &reviewMessage{}
	}
	err = runTurn(safeCtx, app, req.Task, a.turnTimeout, func() error {
		if err := execution.Mark(ctx, execution.Executor, execution.Passed); err != nil {
			return err
		}
		stage, reason = execution.Turn, execution.TurnFailed
		return execution.Mark(ctx, stage, execution.Started)
	})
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
	var resultErr error
	if stage == execution.Turn {
		resultErr = checkResult()
	}
	if err := errors.Join(err, resultErr); err != nil {
		return err
	}
	if err := execution.Mark(ctx, stage, execution.Passed); err != nil {
		return err
	}
	if a.reviewOnly {
		_, err := io.WriteString(out, app.review.text)
		return err
	}
	stage, reason = execution.Export, execution.ExportFailed
	if err := execution.Mark(ctx, stage, execution.Started); err != nil {
		return err
	}
	if err := session.Finish(ctx, out); err != nil {
		return err
	}
	return execution.Mark(ctx, stage, execution.Passed)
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

func runTurn(ctx context.Context, app *rpc, task string, timeout time.Duration, ready func() error) error {
	setup, cancelSetup := context.WithTimeout(ctx, 20*time.Second)
	defer cancelSetup()
	if err := initialize(setup, app); err != nil {
		return err
	}
	workspace := remotewire.Workspace
	selection := []any{map[string]any{
		"environmentId": "worker", "cwd": workspace, "runtimeWorkspaceRoots": []string{workspace},
	}}
	var selected struct {
		CWD            string `json:"cwd"`
		ApprovalPolicy string `json:"approvalPolicy"`
		Sandbox        struct {
			Type string `json:"type"`
		} `json:"sandbox"`
		ID struct {
			ID string `json:"id"`
		} `json:"thread"`
	}
	threadParams := map[string]any{
		"cwd": workspace, "runtimeWorkspaceRoots": []string{workspace}, "environments": selection,
	}
	if app.review != nil {
		threadParams["sandbox"] = "read-only"
		threadParams["approvalPolicy"] = "never"
	}
	if err := app.call(setup, "thread/start", threadParams, &selected); err != nil {
		return err
	}
	if selected.ID.ID == "" || selected.CWD != workspace {
		return errors.New("app-server did not start a thread in the worker workspace")
	}
	if app.review != nil && (selected.Sandbox.Type != "readOnly" || selected.ApprovalPolicy != "never") {
		return errors.New("app-server did not confirm a read-only reviewer thread with approvals disabled")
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

	if err := ready(); err != nil {
		return err
	}
	running := ctx
	if timeout > 0 {
		var stop context.CancelFunc
		running, stop = context.WithTimeout(ctx, timeout)
		defer stop()
	}
	params := map[string]any{
		"threadId": selected.ID.ID,
		"input":    []any{map[string]any{"type": "text", "text": task, "textElements": []any{}}},
	}
	var started struct {
		Turn turn `json:"turn"`
	}
	if app.review != nil {
		app.review.thread = selected.ID.ID
	}
	startCtx, cancelStart := context.WithTimeout(running, 20*time.Second)
	err := app.call(startCtx, "turn/start", params, &started)
	cancelStart()
	if err != nil {
		return err
	}
	if started.Turn.ID == "" {
		return errors.New("app-server returned no turn ID")
	}
	if app.review != nil {
		app.review.expectedTurn = started.Turn.ID
	}
	if err := app.waitTurn(running, selected.ID.ID, started.Turn.ID); err != nil {
		interrupt, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = app.call(interrupt, "turn/interrupt",
			map[string]string{"threadId": selected.ID.ID, "turnId": started.Turn.ID}, nil)
		return err
	}
	if app.review != nil {
		return app.review.validate(app.secrets)
	}
	return nil
}

func initialize(ctx context.Context, app *rpc) error {
	client := map[string]any{
		"clientInfo":   map[string]string{"name": "basecamp", "title": "Basecamp", "version": "0.1.0"},
		"capabilities": map[string]bool{"experimentalApi": true},
	}
	if err := app.call(ctx, "initialize", client, nil); err != nil {
		return err
	}
	return app.send(ctx, "initialized", 0, nil)
}
