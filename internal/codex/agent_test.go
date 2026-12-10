package codex

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/remotewire"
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

func TestRPCReadsLargeNotificationAndReportsDecodeFailure(t *testing.T) {
	app := &rpc{messages: make(chan rpcMessage, 1), stop: make(chan struct{}), readerDone: make(chan struct{})}
	go app.read(strings.NewReader(`{"method":"test/notification","params":{"delta":"` +
		strings.Repeat("x", 3<<20) + `"}}` + "\n{broken\n"))
	if m, err := app.next(t.Context()); err != nil || m.Method != "test/notification" {
		t.Fatalf("notification = %s, %v", m.Method, err)
	}
	if _, err := app.next(t.Context()); err == nil || !strings.Contains(err.Error(), "decode app-server") {
		t.Fatalf("stream failure = %v", err)
	}
}

func TestRPCReportsFailedCommandWithoutLoggingTheCommand(t *testing.T) {
	var progress, detail string
	app := &rpc{
		logCtx:  execution.WithDiagnostics(t.Context(), func(s string) { progress = s }, func(s string) { detail = s }),
		secrets: []string{"fixture-token"},
	}
	app.observe(rpcMessage{Method: "item/completed", Params: []byte(`{"item":{"type":"commandExecution",
		"exitCode":2,"command":"do not record arguments","aggregatedOutput":"missing compiler (fixture-token)"}}`)})
	if progress != "Worker command exited with code 2." || !strings.Contains(detail, "missing compiler ([redacted])") ||
		strings.Contains(detail, "record arguments") || strings.Contains(detail, "fixture-token") {
		t.Fatalf("unexpected progress or diagnostic: %q, %q", progress, detail)
	}
}

func TestRPCReportsNativeProgressBeforeTurnCompletes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	progress := make(chan string, 16)
	logCtx := execution.WithDiagnostics(ctx, func(s string) { progress <- s }, nil)
	logCtx = execution.WithDiagnosticSecrets(logCtx, "executor-fixture")
	app := &rpc{
		logCtx: logCtx, secrets: []string{"app-fixture"},
		messages: make(chan rpcMessage), stop: make(chan struct{}), readerDone: make(chan struct{}),
	}
	in, out := io.Pipe()
	defer in.Close()
	defer out.Close()
	defer close(app.stop)
	stopRead := context.AfterFunc(ctx, func() { _ = in.CloseWithError(ctx.Err()) })
	defer stopRead()
	go app.read(in)
	done := make(chan error, 1)
	go func() { done <- app.waitTurn(ctx, "thread", "turn") }()
	encode := json.NewEncoder(out)
	send := func(method, params string) {
		t.Helper()
		if err := encode.Encode(rpcMessage{Method: method, Params: json.RawMessage(params)}); err != nil {
			t.Fatal(err)
		}
	}

	send("item/started", `{"item":{"type":"agentMessage","id":"a","phase":"commentary","text":""}}`)
	send("item/agentMessage/delta", `{"itemId":"a","delta":"app-"}`)
	send("item/agentMessage/delta", `{"itemId":"a","delta":"fixture"}`)
	send("item/reasoning/summaryTextDelta", `{"itemId":"r","delta":"hidden summary"}`)
	send("item/reasoning/textDelta", `{"itemId":"r","delta":"hidden reasoning"}`)
	send("item/completed", `{"item":{"type":"reasoning","summary":["hidden summary"],"content":["hidden reasoning"]}}`)
	send("item/completed", `{"item":{"type":"agentMessage","phase":"final_answer","text":"final response"}}`)
	send("item/completed", `{"item":{"type":"agentMessage","phase":null,"text":"unclassified response"}}`)
	send("item/completed", `{"item":{"type":"agentMessage","phase":"commentary","text":"I found the bug.\n\u001b[31mTokens: app-fixture executor-fixture."}}`)
	send("turn/plan/updated", `{"explanation":"I isolated the failure.","plan":[{"step":"Inspect routing","status":"completed"},{"step":"Add a regression","status":"inProgress"},{"step":"Run tests","status":"pending"}]}`)
	send("item/completed", `{"item":{"type":"plan","text":"Check reconnect behavior."}}`)

	// Don't send turn/completed until all expected progress is visible.
	for _, want := range []string{
		"Codex commentary: I found the bug. [31mTokens: [redacted] [redacted].",
		"Codex plan: I isolated the failure. | completed: Inspect routing | in progress: Add a regression | pending: Run tests",
		"Codex plan: Check reconnect behavior.",
	} {
		select {
		case got := <-progress:
			if got != want {
				t.Fatalf("progress = %q, want %q", got, want)
			}
		case err := <-done:
			t.Fatalf("turn ended before progress arrived: %v", err)
		case <-ctx.Done():
			t.Fatalf("missing progress %q before turn completion", want)
		}
	}
	send("turn/completed", `{"threadId":"thread","turn":{"id":"turn","status":"completed"}}`)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(progress) != 0 {
		t.Fatalf("unexpected extra progress: %q", <-progress)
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

func startSyntheticRPC(t *testing.T, localStatus string, onTurnStart func(chan<- rpcMessage, func()), onInterrupt func(chan<- rpcMessage)) (*rpc, func()) {
	t.Helper()
	childRead, hostWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	app := &rpc{
		input:    hostWrite,
		messages: make(chan rpcMessage),
		stop:     make(chan struct{}),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer childRead.Close()
		defer close(app.messages)
		scanner := bufio.NewScanner(childRead)
		localChecked := false
		for scanner.Scan() {
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
			}
			if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
				return
			}
			reply := func(res any) {
				b, _ := json.Marshal(res)
				app.messages <- rpcMessage{ID: req.ID, Result: b}
			}
			switch req.Method {
			case "initialize":
				reply(map[string]any{})
			case "initialized":
			case "environment/info":
				reply(map[string]any{"cwd": "file://" + remotewire.Workspace})
			case "thread/start":
				var p struct {
					Sandbox      string `json:"sandbox"`
					Environments []struct {
						EnvironmentID string `json:"environmentId"`
						CWD           string `json:"cwd"`
					} `json:"environments"`
				}
				if err := json.Unmarshal(req.Params, &p); err != nil || !localChecked || localStatus != "unknown" ||
					p.Sandbox != "danger-full-access" || len(p.Environments) != 1 ||
					p.Environments[0].EnvironmentID != "worker" || p.Environments[0].CWD != remotewire.Workspace {
					t.Error("thread did not request unsandboxed execution exclusively in the worker after rejecting local execution")
				}
				reply(map[string]any{
					"cwd":                   remotewire.Workspace,
					"runtimeWorkspaceRoots": []string{remotewire.Workspace},
					"model":                 "gpt-6.2-sol",
					"modelProvider":         subscriptionProvider,
					"thread":                map[string]string{"id": "thr_1"},
				})
			case "environment/status":
				var p struct {
					EnvironmentID string `json:"environmentId"`
				}
				_ = json.Unmarshal(req.Params, &p)
				if p.EnvironmentID == "local" {
					localChecked = true
					reply(map[string]string{"status": localStatus})
				} else {
					reply(map[string]string{"status": "ready"})
				}
			case "turn/start":
				started := func() {
					reply(map[string]any{"turn": map[string]string{"id": "turn_1", "status": "in_progress"}})
				}
				if onTurnStart != nil {
					onTurnStart(app.messages, started)
				} else {
					started()
				}
			case "turn/interrupt":
				reply(map[string]any{})
				if onInterrupt != nil {
					onInterrupt(app.messages)
				}
			}
		}
	}()
	return app, func() {
		_ = hostWrite.Close()
		<-done
	}
}

func finalAnswer(threadID, turnID, text string) rpcMessage {
	params, _ := json.Marshal(map[string]any{
		"threadId": threadID, "turnId": turnID,
		"item": map[string]string{"type": "agentMessage", "id": "final", "phase": "final_answer", "text": text},
	})
	return rpcMessage{Method: "item/completed", Params: params}
}

func TestRunTurnCapturesOnlyItsFinalResponse(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		want         []string
	}{
		{"success", "completed", []string{"Early answer.\n\nChanged: [redacted]", "Final engineering results."}},
		{"failure", "failed", []string{"Early answer.\n\nChanged: [redacted]"}},
		{"no final response", "completed", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, cleanup := startSyntheticRPC(t, "unknown", func(messages chan<- rpcMessage, reply func()) {
				if tc.want != nil {
					messages <- finalAnswer("thr_1", "turn_1", "Early answer.\n\nChanged: local-fixture")
				}
				messages <- finalAnswer("thr_1", "old_turn", "Early unrelated turn")
				messages <- finalAnswer("old_thread", "turn_1", "Early unrelated thread")
				reply()
				for _, m := range []rpcMessage{
					finalAnswer("old_thread", "turn_1", "Unrelated thread"),
					finalAnswer("thr_1", "old_turn", "Unrelated turn"),
					finalAnswer("thr_1", "", "Missing turn ID"),
					finalAnswer("thr_1", "turn_1", "\n\u001b\t"),
					{Method: "item/started", Params: finalAnswer("thr_1", "turn_1", "Incomplete item").Params},
					{Method: "item/agentMessage/delta", Params: []byte(`{"threadId":"thr_1","turnId":"turn_1","delta":"Partial text"}`)},
					{Method: "item/reasoning/summaryTextDelta", Params: []byte(`{"threadId":"thr_1","turnId":"turn_1","delta":"Hidden summary delta"}`)},
					{Method: "item/completed", Params: []byte(`{"threadId":"thr_1","turnId":"turn_1","item":{"type":"reasoning","phase":"final_answer","text":"Hidden reasoning","summary":["Hidden summary"]}}`)},
					{Method: "item/completed", Params: []byte(`{"threadId":"thr_1","turnId":"turn_1","item":{"type":"agentMessage","phase":"commentary","text":"Commentary"}}`)},
					{Method: "item/completed", Params: []byte(`{"threadId":"thr_1","turnId":"turn_1","item":{"type":"agentMessage","text":"Unclassified message"}}`)},
				} {
					messages <- m
				}
				if tc.name == "success" {
					messages <- finalAnswer("thr_1", "turn_1", "Final engineering results.")
				}
				messages <- rpcMessage{
					Method: "turn/completed",
					Params: []byte(`{"threadId":"thr_1","turn":{"id":"turn_1","status":"` + tc.status + `"}}`),
				}
			}, nil)
			defer cleanup()

			var got []string
			app.logCtx = execution.WithAgentSummary(t.Context(), func(text string) { got = append(got, text) })
			app.secrets = []string{"local-fixture"}
			err := runTurn(t.Context(), app, "fixture", 0, func() error { return nil })
			if (err != nil) != (tc.status == "failed") || !slices.Equal(got, tc.want) {
				t.Fatalf("runTurn error = %v, final responses = %q, want %q", err, got, tc.want)
			}
		})
	}
}

func TestRunTurnRejectsLocalExecutor(t *testing.T) {
	app, cleanup := startSyntheticRPC(t, "ready", nil, nil)
	defer cleanup()
	err := runTurn(t.Context(), app, "do not start", 0, func() error {
		t.Error("turn became ready with a local executor")
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "exposes a local executor") {
		t.Fatalf("runTurn error = %v, want local executor rejection", err)
	}
}

func TestRunTurnUnboundedByDefaultAndOwnerCancellation(t *testing.T) {
	t.Run("active turn with no deadline runs quietly until completion", func(t *testing.T) {
		turnStarted := make(chan struct{})
		completeNow := make(chan struct{})
		app, cleanup := startSyntheticRPC(t, "unknown", func(messages chan<- rpcMessage, reply func()) {
			reply()
			close(turnStarted)
			<-completeNow
			messages <- rpcMessage{
				Method: "turn/completed",
				Params: []byte(`{"threadId":"thr_1","turn":{"id":"turn_1","status":"completed"}}`),
			}
		}, nil)
		defer cleanup()

		readyCalled := make(chan struct{})
		done := make(chan error, 1)
		// Pass context.Background() (no deadline) and timeout=0 (unset) to prove
		// runTurn imposes bounded control deadlines on setup/turn/start without
		// imposing an arbitrary turn deadline on active execution.
		go func() {
			done <- runTurn(context.Background(), app, "long quiet build", 0, func() error {
				close(readyCalled)
				return nil
			})
		}()
		select {
		case <-readyCalled:
		case <-time.After(2 * time.Second):
			t.Fatal("setup did not become ready")
		}
		select {
		case <-turnStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("turn/start did not run")
		}
		time.Sleep(40 * time.Millisecond)
		select {
		case err := <-done:
			t.Fatalf("active quiet turn ended prematurely: %v", err)
		default:
		}
		close(completeNow)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("runTurn failed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("runTurn did not finish after turn/completed")
		}
	})

	t.Run("owner cancellation interrupts active turn cleanly", func(t *testing.T) {
		started := make(chan struct{})
		interrupted := make(chan struct{})
		app, cleanup := startSyntheticRPC(t, "unknown", func(messages chan<- rpcMessage, reply func()) {
			reply()
			// Unbuffered send guarantees runTurn has completed turn/start and
			// is actively blocked inside waitTurn before cancel() runs.
			messages <- rpcMessage{Method: "item/started"}
			close(started)
		}, func(messages chan<- rpcMessage) {
			close(interrupted)
			messages <- finalAnswer("thr_1", "turn_1", "These checks were still running.")
			messages <- rpcMessage{
				Method: "turn/completed",
				Params: []byte(`{"threadId":"thr_1","turn":{"id":"turn_1","status":"interrupted"}}`),
			}
		})
		defer cleanup()

		ctx, cancel := context.WithCancel(t.Context())
		var summary string
		app.logCtx = execution.WithAgentSummary(ctx, func(text string) { summary = text })
		done := make(chan error, 1)
		go func() {
			done <- runTurn(ctx, app, "cancel active work", 0, func() error { return nil })
		}()
		<-started
		cancel()
		select {
		case <-interrupted:
		case <-time.After(2 * time.Second):
			t.Fatal("owner cancellation did not send bounded turn/interrupt")
		}
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if summary != "These checks were still running." {
			t.Fatalf("missing final response during cancellation: %q", summary)
		}
	})
}
