package codex

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/job"
)

func TestTransportFailureAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(vm, link chan struct{}, cancel context.CancelFunc)
		want error
	}{
		{"VM exited", func(vm, _ chan struct{}, _ context.CancelFunc) { close(vm) }, ErrDisconnect},
		{"relay closed", func(_, link chan struct{}, _ context.CancelFunc) { close(link) }, ErrDisconnect},
		{"canceled", func(_, _ chan struct{}, cancel context.CancelFunc) { cancel() }, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			vm, link := make(chan struct{}), make(chan struct{})
			watched, stop := watchTransport(ctx, vm, link)
			defer stop()
			tc.stop(vm, link, cancel)
			<-watched.Done()
			if got := context.Cause(watched); !errors.Is(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	watched, stop := watchTransport(ctx, make(chan struct{}), make(chan struct{}))
	defer stop()
	<-watched.Done()
	if !errors.Is(context.Cause(watched), context.DeadlineExceeded) {
		t.Fatal("deadline did not propagate to the app-server")
	}
}

func TestWaitForBoundTurn(t *testing.T) {
	for _, tc := range []struct {
		params string
		ok     bool
	}{
		{`{"threadId":"one","turn":{"id":"task","status":"completed"}}`, true},
		{`{"threadId":"other","turn":{"id":"task","status":"completed"}}`, false},
		{`{"threadId":"one","turn":{"id":"other","status":"completed"}}`, false},
		{`{"threadId":"one","turn":{"id":"task","status":"interrupted"}}`, false},
	} {
		app := &rpc{terminal: &rpcMessage{Method: "turn/completed", Params: []byte(tc.params)}}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := app.waitTurn(ctx, "one", "task")
		cancel()
		if (err == nil) != tc.ok {
			t.Fatalf("unexpected result %v for %s", err, tc.params)
		}
	}
}

func TestFixtureRejectsOtherPathsAndCredentials(t *testing.T) {
	for _, tc := range []struct {
		path, bearer string
		status       int
	}{
		{"/v1/responses", "wrong", http.StatusUnauthorized},
		{"/other", "fixture-only-token", http.StatusNotFound},
		{"/v1/responses?extra=1", "fixture-only-token", http.StatusNotFound},
		{"/v1/responses", "fixture-only-token", http.StatusOK},
	} {
		f := &fixture{key: "fixture-only-token"}
		r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(`{"model":"basecamp-synthetic","tools":[{"name":"exec_command"}]}`))
		r.Header.Set("Authorization", "Bearer "+tc.bearer)
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%s: got HTTP %d, want %d", tc.path, w.Code, tc.status)
		}
	}
}

type workerWithoutExecutor struct{}

func (workerWithoutExecutor) Destroy(context.Context) error { return nil }

func TestExecutorReadinessFailureIsRecorded(t *testing.T) {
	var events []execution.Event
	ctx := execution.WithObserver(t.Context(), func(e execution.Event) error {
		events = append(events, e)
		return nil
	})
	_, err := (Agent{}).Run(ctx, workerWithoutExecutor{}, job.Request{})
	if err == nil || len(events) != 2 || events[1].Stage != execution.Executor ||
		events[1].Reason != execution.ExecutorFailed {
		t.Fatalf("unexpected executor evidence: %v", events)
	}
}
