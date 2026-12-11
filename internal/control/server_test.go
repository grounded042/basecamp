package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
)

type fixtureRunner struct {
	started chan Job
	finish  chan struct{}
}

func (f fixtureRunner) Profile(_, pin string) (Profile, error) {
	if pin != "" && pin != "fixture" {
		return Profile{}, errors.New("fixture changed")
	}
	secs := 10
	return Profile{Pin: "fixture", Mode: "mock", Allowed: true, Budget: Budget{MaxTaskSeconds: &secs}}, nil
}

func (f fixtureRunner) Run(ctx context.Context, _ Project, j Job, log func(string) error) (*Review, error) {
	if err := log("Fixture running."); err != nil {
		return nil, err
	}
	select {
	case f.started <- j:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-f.finish:
		return &Review{Kind: "mock"}, nil
	}
}

func TestProjectLifecycle(t *testing.T) {
	dir := shortTestDir(t)
	fixture := fixtureRunner{started: make(chan Job), finish: make(chan struct{})}
	stop := startControl(t, dir, fixture)
	defer func() { stop() }()
	if _, err := Request(t.Context(), dir, "POST", "/projects", map[string]string{"id": "demo", "mode": "standing"}); err == nil {
		t.Fatal("registration accepted capability fields")
	}
	first := request[ProjectView](t, dir, "POST", "/projects", map[string]string{"id": "demo"})
	request[ProjectView](t, dir, "POST", "/projects", map[string]string{"id": "other"})
	if first.ID != "demo" || first.Profile == nil || first.Profile.Mode != "mock" || len(request[[]ProjectView](t, dir, "GET", "/projects", nil)) != 2 {
		t.Fatal("registered projects are missing from registry")
	}
	if err := Serve(t.Context(), dir, fixture); err == nil {
		t.Fatal("a second daemon opened the same state")
	}
	jobPath := "/projects/demo/jobs"
	task := strings.Repeat("<>", 4096)
	a := request[Job](t, dir, "POST", jobPath, map[string]string{"task": task})
	if j := waitStarted(t, fixture); j.ID != a.ID || j.Task != task || j.Budget.MaxTaskSeconds == nil || *j.Budget.MaxTaskSeconds != 10 {
		t.Fatal("incorrect job or budget dispatched")
	}
	b := request[Job](t, dir, "POST", jobPath, map[string]string{"task": "second"})
	request[ProjectView](t, dir, "POST", "/projects/demo/pause", nil)
	if _, err := Request(t.Context(), dir, "POST", jobPath, map[string]string{"task": "paused"}); err == nil {
		t.Fatal("a paused project accepted a task")
	}
	if _, err := Request(t.Context(), dir, "GET", "/projects/other/jobs/"+a.ID, nil); err == nil {
		t.Fatal("another project resolved this job ID")
	}
	request[Job](t, dir, "POST", jobPath+"/"+a.ID+"/cancel", nil)
	waitStatus(t, dir, jobPath+"/"+a.ID, Canceled)
	if j := request[Job](t, dir, "GET", jobPath+"/"+b.ID, nil); j.Status != Queued {
		t.Fatal("pause did not hold the queued job")
	}
	stop()
	for _, file := range []string{"state.json", "control.lock"} {
		if info, err := os.Stat(filepath.Join(dir, file)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s is missing or exposed", file)
		}
	}
	stop = startControl(t, dir, fixture)
	if p := request[ProjectView](t, dir, "GET", "/projects/demo", nil); !p.Paused {
		t.Fatal("project pause did not persist")
	}
	request[ProjectView](t, dir, "POST", "/projects/demo/resume", nil)
	if j := waitStarted(t, fixture); j.ID != b.ID {
		t.Fatal("daemon did not resume the original queued job")
	}
	fixture.finish <- struct{}{}
	waitStatus(t, dir, jobPath+"/"+b.ID, Succeeded)
	if logs := request[[]Event](t, dir, "GET", jobPath+"/"+b.ID+"/logs", nil); len(logs) < 4 {
		t.Fatal("missing job progress logs")
	}
	if reviews := request[[]Job](t, dir, "GET", "/reviews", nil); len(reviews) != 1 || reviews[0].ID != b.ID {
		t.Fatal("completed mock review is missing")
	}
	request[Job](t, dir, "POST", jobPath+"/"+b.ID+"/ack", nil)
	if reviews := request[[]Job](t, dir, "GET", "/reviews", nil); len(reviews) != 0 {
		t.Fatal("acknowledged entry was still pending")
	}
}

func TestFailedJobDiagnosticsSurviveRestart(t *testing.T) {
	dir := shortTestDir(t)
	const secret = "fixture-job-capability"
	runner := standingFixture{run: func(ctx context.Context) error {
		execution.Progress(ctx, "Worker command exited with code 2.")
		execution.Detail(ctx, "Codex stderr", "executor denied "+secret+"\x1b[31m", secret)
		out := execution.DiagnosticWriter(ctx, "Codex terminal", secret)
		_, _ = io.WriteString(out, "begin-large\n"+strings.Repeat("z", 144<<10)+"\nend-large\n")
		out.Close()
		return errors.New("app-server rejected thread/start (RPC code -32603)")
	}}
	stop := startControl(t, dir, runner)
	defer func() { stop() }()
	request[ProjectView](t, dir, "POST", "/projects", map[string]string{"id": "demo"})
	request[ProjectView](t, dir, "POST", "/projects/demo/resume", nil)
	path := "/projects/demo/jobs"
	j := request[Job](t, dir, "POST", path, map[string]string{"task": "exercise stderr"})
	waitStatus(t, dir, path+"/"+j.ID, Failed)
	stop()

	stop = startControl(t, dir, runner)
	var events []Event
	if err := StreamLogs(t.Context(), dir, path+"/"+j.ID+"/logs", func(r io.Reader) error {
		return json.NewDecoder(r).Decode(&events)
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{"Worker command exited with code 2.", "executor denied [redacted]", "RPC code -32603", "begin-large", "end-large"}
	var found strings.Builder
	for _, event := range events {
		found.WriteString(event.Message + "\n")
	}
	for _, message := range want {
		if !strings.Contains(found.String(), message) {
			t.Errorf("missing diagnostic %q", message)
		}
	}
	if strings.Contains(found.String(), secret) || strings.ContainsRune(found.String(), '\x1b') {
		t.Fatal("diagnostics retained a capability or terminal escape")
	}
	if len(found.String()) < 144<<10 {
		t.Fatal("logs were truncated")
	}
	f, err := os.Stat(filepath.Join(dir, "job-"+j.ID+".log"))
	if err != nil || f.Mode().Perm() != 0o600 {
		t.Fatalf("diagnostic file is missing or exposed: %v", err)
	}
}

func TestCrashRecoveryPausesAndDoesNotReplay(t *testing.T) {
	dir := shortTestDir(t)
	state := snapshot{
		Version: 1, Projects: map[string]Project{"demo": {ID: "demo", Pin: "fixture"}},
		Jobs: map[string]Job{
			"running": {ID: "running", Project: "demo", Status: Running},
			"queued":  {ID: "queued", Project: "demo", Status: Queued},
		},
	}
	if err := save(dir, state); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: Socket(dir), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := errors.Join(os.Chmod(Socket(dir), 0o600), listener.Close()); err != nil {
		t.Fatal(err)
	}
	fixture := fixtureRunner{started: make(chan Job), finish: make(chan struct{})}
	stop := startControl(t, dir, fixture)
	defer stop()
	if p := request[ProjectView](t, dir, "GET", "/projects/demo", nil); !p.Paused {
		t.Fatal("in-flight job at restart did not pause its project")
	}
	if j := request[Job](t, dir, "GET", "/projects/demo/jobs/running", nil); j.Status != Interrupted {
		t.Fatal("in-flight job at restart was not marked interrupted")
	}
	if j := request[Job](t, dir, "GET", "/projects/demo/jobs/queued", nil); j.Status != Queued {
		t.Fatal("queued sibling was dispatched despite the pause")
	}
}

func TestRefusesUnsafeEndpoint(t *testing.T) {
	dir := shortTestDir(t)
	fixture := fixtureRunner{}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Serve(t.Context(), dir, fixture); err == nil {
		t.Fatal("daemon accepted a state directory open to other users")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	canary := filepath.Join(dir, "canary")
	if err := os.WriteFile(canary, []byte("outside the socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canary, Socket(dir)); err != nil {
		t.Fatal(err)
	}
	if err := Serve(t.Context(), dir, fixture); err == nil {
		t.Fatal("daemon accepted a symlink as its socket path")
	}
	if data, err := os.ReadFile(canary); err != nil || string(data) != "outside the socket" {
		t.Fatal("unsafe socket path modified its target")
	}
}

func shortTestDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bc-control-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startControl(t *testing.T, dir string, runner Runner) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, dir, runner) }()
	until := time.Now().Add(5 * time.Second)
	for time.Now().Before(until) {
		select {
		case err := <-done:
			t.Fatalf("start control daemon: %v", err)
		default:
		}
		if _, err := Request(t.Context(), dir, "GET", "/projects", nil); err == nil {
			stopped := false
			return func() {
				if stopped {
					return
				}
				stopped = true
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	t.Fatal("daemon socket did not become ready")
	return nil
}

func request[T any](t *testing.T, dir, method, path string, body any) T {
	t.Helper()
	var value T
	raw, err := Request(t.Context(), dir, method, path, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func waitStarted(t *testing.T, r fixtureRunner) Job {
	t.Helper()
	select {
	case j := <-r.started:
		return j
	case <-time.After(5 * time.Second):
		t.Fatal("queued job did not start")
		return Job{}
	}
}

func waitStatus(t *testing.T, dir, path, want string) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for time.Now().Before(until) {
		if j := request[Job](t, dir, "GET", path, nil); j.Status == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("job did not reach %s", want)
}

type standingFixture struct {
	run func(context.Context) error
}

func (r standingFixture) Profile(_, _ string) (Profile, error) {
	return Profile{Pin: "fixture", Mode: "standing", Repository: "owner/repo", RepositoryID: 7, TargetBranch: "main", Allowed: true}, nil
}

func (r standingFixture) Run(ctx context.Context, _ Project, _ Job, _ func(string) error) (*Review, error) {
	return nil, r.run(ctx)
}

func TestStandingEvidenceSurvivesRestart(t *testing.T) {
	dir := shortTestDir(t)
	init := snapshot{
		Version: 1, Projects: map[string]Project{"demo": {ID: "demo", Pin: "fixture"}},
		Jobs: map[string]Job{"fixture": {ID: "fixture", Project: "demo", Status: Queued}},
	}
	r := standingFixture{run: func(ctx context.Context) error {
		if err := execution.Admit(ctx, func() error { return nil }); err != nil {
			return err
		}
		for _, e := range []execution.Event{
			{Stage: execution.Admission, Outcome: execution.Passed},
			{Stage: execution.Provider, Outcome: execution.Dispatched},
			{Stage: execution.Provider, Outcome: execution.Forwarded},
			{Stage: execution.Branch, Outcome: execution.Passed},
			{Stage: execution.Draft, Outcome: execution.Passed, PullRequest: 123},
			{Stage: execution.TokenCleanup, Outcome: execution.Failed, Reason: execution.CleanupFailed, HTTPStatus: 503},
		} {
			if err := execution.Record(ctx, e); err != nil {
				return err
			}
		}
		return errors.New("synthetic-credential-canary")
	}}
	s := &server{dir: dir, runner: r, state: init, fault: make(chan error, 1)}
	if !s.runNext(t.Context()) {
		t.Fatal("fixture did not run")
	}
	state, err := load(dir)
	if err != nil {
		t.Fatal(err)
	}
	j := state.Jobs["fixture"]
	if j.Status != Failed || j.Failure == nil || j.Failure.Stage != execution.TokenCleanup ||
		j.Repository != "owner/repo" || j.RepositoryID != 7 || j.TargetBranch != "main" || j.PublishBranch != "basecamp/fixture" ||
		j.Review == nil || j.Review.URL != "https://github.com/owner/repo/pull/123" || len(j.Events) != 8 {
		t.Fatalf("unexpected persisted result: %+v", j)
	}
	j.Status = Running
	state.Jobs[j.ID] = j
	if err := recoverJobs(dir, state); err != nil {
		t.Fatal(err)
	}
	state, err = load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := state.Jobs[j.ID]; got.Status != Interrupted || got.Review == nil ||
		got.Review.URL != j.Review.URL || len(got.Events) != 9 || !state.Projects["demo"].Paused {
		t.Fatalf("interruption discarded evidence: %+v", got)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || strings.Contains(string(raw), "synthetic-credential-canary") {
		t.Fatalf("persisted unsanitized error, or could not read state: %v", err)
	}
}

func TestStandingCancellationPrecedesReservation(t *testing.T) {
	dir := shortTestDir(t)
	init := snapshot{
		Version: 1, Projects: map[string]Project{"demo": {ID: "demo", Pin: "fixture"}},
		Jobs: map[string]Job{"fixture": {ID: "fixture", Project: "demo", Status: Queued, Standing: true}},
	}
	checking, tryReserve := make(chan struct{}), make(chan struct{})
	r := standingFixture{run: func(ctx context.Context) error {
		close(checking)
		<-tryReserve
		return execution.Admit(ctx, func() error {
			t.Error("canceled preflight reserved an attempt")
			return nil
		})
	}}
	s := &server{dir: dir, runner: r, state: init, fault: make(chan error, 1)}
	done := make(chan bool, 1)
	go func() { done <- s.runNext(t.Context()) }()
	select {
	case <-checking:
	case <-time.After(time.Second):
		t.Fatal("preflight did not start")
	}
	s.mu.Lock()
	status := s.state.Jobs["fixture"].Status
	s.mu.Unlock()
	canceled, err := s.cancel("demo", "fixture")
	close(tryReserve)
	if status != Checking || err != nil || canceled.Status != Canceling {
		t.Fatalf("could not cancel checking job: %s, %+v, %v", status, canceled, err)
	}
	if !<-done {
		t.Fatal("could not persist canceled job")
	}
	if s.state.Jobs["fixture"].Status != Canceled {
		t.Fatal("job did not finish canceled")
	}
}

type diagnosticFixture struct {
	fixtureRunner
	diag Diagnostics
}

func (d diagnosticFixture) Diagnostics() Diagnostics { return d.diag }

func TestStatusEndpointDiagnostics(t *testing.T) {
	dir := shortTestDir(t)
	runner := diagnosticFixture{
		diag: Diagnostics{
			AllowStanding: false,
			SecretsDir:    "/private/var/db/basecamp/secrets",
			Credentials: &CredentialStatus{
				SIWC:         "not_enrolled",
				GitHubAppKey: "not_enrolled",
			},
		},
	}
	stop := startControl(t, dir, runner)
	defer stop()

	st := request[Status](t, dir, "GET", "/status", nil)
	if st.Service != "basecamp" || st.StateDir != dir || st.AllowStanding || st.StandingReady {
		t.Fatalf("unexpected initial status: %+v", st)
	}
	if st.Credentials == nil || st.Credentials.SIWC != "not_enrolled" || st.Credentials.GitHubAppKey != "not_enrolled" {
		t.Fatalf("unexpected credential diagnostics: %+v", st.Credentials)
	}
	wantReasons := []string{
		"standing_execution_disabled",
		"siwc_not_enrolled",
		"github_app_key_not_enrolled",
	}
	if len(st.StandingBlockedReasons) != len(wantReasons) {
		t.Fatalf("blocked reasons = %v, want %v", st.StandingBlockedReasons, wantReasons)
	}
	for i, want := range wantReasons {
		if st.StandingBlockedReasons[i] != want {
			t.Fatalf("blocked reasons[%d] = %q, want %q", i, st.StandingBlockedReasons[i], want)
		}
	}
	if st.Projects != 0 || st.Jobs != 0 || st.ActiveJobs != 0 || st.PendingReviews != 0 {
		t.Fatalf("expected zero counts on fresh daemon: %+v", st)
	}
}

func TestStatusEndpointReportsTartStorage(t *testing.T) {
	for _, state := range []string{"warning", "blocked"} {
		t.Run(state, func(t *testing.T) {
			dir := shortTestDir(t)
			storage := StorageStatus{State: state, Path: "/Volumes/Basecamp/tart", Detail: "fixture storage detail"}
			runner := diagnosticFixture{diag: Diagnostics{
				AllowStanding: true,
				Credentials:   &CredentialStatus{SIWC: "present", GitHubAppKey: "present"},
				TartStorage:   &storage,
			}}
			stop := startControl(t, dir, runner)
			defer stop()

			st := request[Status](t, dir, "GET", "/status", nil)
			if st.TartStorage == nil || *st.TartStorage != storage {
				t.Fatalf("storage status = %+v, want %+v", st.TartStorage, storage)
			}
			if st.StandingReady != (state == "warning") {
				t.Fatalf("standing readiness = %v with storage state %q", st.StandingReady, state)
			}
			if state == "blocked" && !slices.Contains(st.StandingBlockedReasons, "tart_storage_unavailable") {
				t.Fatalf("missing storage blocker: %v", st.StandingBlockedReasons)
			}
		})
	}
}

func TestControlLegacyV1BudgetSnapshotLoads(t *testing.T) {
	dir := shortTestDir(t)
	legacy := `{
  "version": 1,
  "projects": {"demo": {"id": "demo", "created_at": "2026-12-01T00:00:00Z", "profile_sha256": "abc", "paused": false}},
  "jobs": {
    "historical": {
      "id": "historical",
      "project": "demo",
      "status": "failed",
      "standing": true,
      "created_at": "2026-12-01T00:00:00Z",
      "budget": {"inference_requests_per_job": 3, "worker_seconds": 120}
    }
  }
}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := load(dir)
	if err != nil {
		t.Fatalf("failed to load legacy v1 snapshot: %v", err)
	}
	j := s.Jobs["historical"]
	if j.Budget.LegacyInferenceRequests == nil || *j.Budget.LegacyInferenceRequests != 3 ||
		j.Budget.LegacyWorkerSeconds == nil || *j.Budget.LegacyWorkerSeconds != 120 {
		t.Fatalf("unexpected legacy budget fields: %+v", j.Budget)
	}
}

func TestControlLongRunningInferenceEventCompaction(t *testing.T) {
	dir := shortTestDir(t)
	init := snapshot{
		Version: 1, Projects: map[string]Project{"demo": {ID: "demo", Pin: "fixture"}},
		Jobs: map[string]Job{"longjob": {ID: "longjob", Project: "demo", Status: Queued, Standing: true, Repository: "owner/repo"}},
	}
	const recoverable = 4
	const totalRequests = 300 // 600 provider events > maxExecutionEvents (512)
	r := standingFixture{run: func(ctx context.Context) error {
		if err := execution.Admit(ctx, func() error { return nil }); err != nil {
			return err
		}
		if err := execution.Record(ctx, execution.Event{Stage: execution.Admission, Outcome: execution.Passed}); err != nil {
			return err
		}
		for i := range totalRequests {
			if i == 150 {
				if err := execution.Record(ctx, execution.Event{Stage: execution.SubscriptionRenewal, Outcome: execution.Passed}); err != nil {
					return err
				}
			}
			if err := execution.Record(ctx, execution.Event{Stage: execution.Provider, Outcome: execution.Dispatched}); err != nil {
				return err
			}
			response := execution.Event{Stage: execution.Provider, Outcome: execution.Forwarded}
			if i >= totalRequests-recoverable-1 && i < totalRequests-1 {
				response = execution.Event{
					Stage: execution.Provider, Outcome: execution.Recoverable,
					Reason: execution.ProviderTransient, HTTPStatus: 503,
				}
			}
			if err := execution.Record(ctx, response); err != nil {
				return err
			}
		}
		return execution.Record(ctx, execution.Event{Stage: execution.Draft, Outcome: execution.Passed, PullRequest: 42})
	}}
	s := &server{dir: dir, runner: r, state: init, fault: make(chan error, 1)}
	if !s.runNext(t.Context()) {
		t.Fatal("long-running standing fixture failed to persist")
	}
	reloaded, err := load(dir)
	if err != nil {
		t.Fatalf("reload compacted state.json: %v", err)
	}
	j := reloaded.Jobs["longjob"]
	if j.Status != Succeeded || j.InferenceDispatched != totalRequests || j.InferenceForwarded != totalRequests-recoverable || j.Failure != nil ||
		j.Review == nil || j.Review.URL != "https://github.com/owner/repo/pull/42" || len(j.Events) > maxExecutionEvents+4 {
		t.Fatalf("unexpected long-running job state: status=%s dispatched=%d forwarded=%d events=%d review=%+v",
			j.Status, j.InferenceDispatched, j.InferenceForwarded, len(j.Events), j.Review)
	}
	sawRenewal, sawAdmission, interruptions := false, false, 0
	for _, ev := range j.Events {
		if ev.Execution != nil && ev.Execution.Outcome == execution.Recoverable {
			interruptions++
		}
		if ev.Execution != nil && ev.Execution.Stage == execution.SubscriptionRenewal && ev.Execution.Outcome == execution.Passed {
			sawRenewal = true
		}
		if ev.Execution != nil && ev.Execution.Stage == execution.Admission && ev.Execution.Outcome == execution.Passed {
			sawAdmission = true
		}
	}
	if !sawRenewal || !sawAdmission || interruptions != recoverable {
		t.Fatalf("compaction dropped evidence: admission=%t renewal=%t, %d recoverable events", sawAdmission, sawRenewal, interruptions)
	}
}

type configurableProfileRunner struct {
	profile func(id, pin string) (Profile, error)
}

func (r configurableProfileRunner) Profile(id, pin string) (Profile, error) {
	return r.profile(id, pin)
}

func (r configurableProfileRunner) Run(context.Context, Project, Job, func(string) error) (*Review, error) {
	return &Review{Kind: "mock"}, nil
}

func TestSubmitStructuredAuthorizationErrors(t *testing.T) {
	dir := shortTestDir(t)
	expiredAt := time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)
	var currentProfile func(id, pin string) (Profile, error)
	currentProfile = func(_, _ string) (Profile, error) {
		return Profile{
			Pin:               "pin-1",
			Mode:              "standing",
			Repository:        "owner/repo",
			RepositoryID:      7,
			TargetBranch:      "main",
			Model:             "gpt-6.2-sol",
			Allowed:           false,
			ExpiresAt:         expiredAt,
			AttemptsUsed:      2,
			AttemptLimit:      2,
			AttemptsRemaining: 0,
			BlockedReasons: []string{
				ReasonStandingAuthorizationExpired,
				ReasonStandingAllowanceExhausted,
			},
		}, nil
	}
	runner := configurableProfileRunner{profile: func(id, pin string) (Profile, error) {
		return currentProfile(id, pin)
	}}
	stop := startControl(t, dir, runner)
	defer stop()

	// Register project even while expired+exhausted (registration pins the valid profile).
	reg := request[ProjectView](t, dir, "POST", "/projects", map[string]string{"id": "demo"})
	if !reg.Paused || !slices.Equal(reg.BlockedReasons, []string{
		ReasonProjectPaused, ReasonStandingAuthorizationExpired, ReasonStandingAllowanceExhausted,
	}) || reg.Hint == "" {
		t.Fatalf("expected structured blocked reasons and hint on inspect/register, got %+v", reg)
	}
	request[ProjectView](t, dir, "POST", "/projects/demo/resume", nil)

	// Submitting to an expired AND exhausted project returns specific structured error.
	_, err := Request(t.Context(), dir, "POST", "/projects/demo/jobs", map[string]string{"task": "Update docs"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T: %v", err, err)
	}
	if apiErr.Status != 409 || apiErr.Code != ErrCodeAuthorizationDenied ||
		len(apiErr.Reasons) != 2 ||
		apiErr.Reasons[0] != ReasonStandingAuthorizationExpired ||
		apiErr.Reasons[1] != ReasonStandingAllowanceExhausted ||
		strings.Contains(apiErr.Message, "operation is unavailable in the current state") ||
		!strings.Contains(apiErr.Message, "expired") ||
		!strings.Contains(apiErr.Message, "2/2") ||
		apiErr.Hint == "" {
		t.Fatalf("unexpected expired+exhausted APIError: %+v", apiErr)
	}

	// Pausing the project adds ReasonProjectPaused alongside standing reasons.
	request[ProjectView](t, dir, "POST", "/projects/demo/pause", nil)
	_, err = Request(t.Context(), dir, "POST", "/projects/demo/jobs", map[string]string{"task": "Update docs"})
	apiErr = nil
	if !errors.As(err, &apiErr) || len(apiErr.Reasons) != 3 || apiErr.Reasons[0] != ReasonProjectPaused {
		t.Fatalf("expected paused + standing reasons, got %+v (err=%v)", apiErr, err)
	}

	// Modified standing policy returns ReasonStandingPolicyModified.
	request[ProjectView](t, dir, "POST", "/projects/demo/resume", nil)
	currentProfile = func(_, _ string) (Profile, error) {
		return Profile{}, &ProfileError{
			Reason:  ReasonStandingPolicyModified,
			Message: "standing policy no longer matches the registered SHA-256",
			Hint:    "Re-pin standing_sha256 and re-register.",
		}
	}
	_, err = Request(t.Context(), dir, "POST", "/projects/demo/jobs", map[string]string{"task": "Update docs"})
	apiErr = nil
	if !errors.As(err, &apiErr) || apiErr.Code != ErrCodeProfileUnavailable ||
		len(apiErr.Reasons) != 1 || apiErr.Reasons[0] != ReasonStandingPolicyModified {
		t.Fatalf("expected standing_policy_modified error, got %+v (err=%v)", apiErr, err)
	}

	// Re-registering an unpaused project returns ErrCodeProjectMustBePaused.
	currentProfile = func(_, _ string) (Profile, error) {
		return Profile{Pin: "pin-2", Mode: "mock", Allowed: true}, nil
	}
	_, err = Request(t.Context(), dir, "POST", "/projects", map[string]string{"id": "demo"})
	apiErr = nil
	if !errors.As(err, &apiErr) || apiErr.Code != ErrCodeProjectMustBePaused {
		t.Fatalf("expected project_must_be_paused error, got %+v (err=%v)", apiErr, err)
	}

	// Missing project returns HTTP 404 with ErrCodeProjectNotFound.
	_, err = Request(t.Context(), dir, "POST", "/projects/missing/jobs", map[string]string{"task": "Update docs"})
	apiErr = nil
	if !errors.As(err, &apiErr) || apiErr.Status != 404 || apiErr.Code != ErrCodeProjectNotFound {
		t.Fatalf("expected project_not_found error, got %+v (err=%v)", apiErr, err)
	}

	// Zero jobs were queued by any rejected submission.
	if jobs := request[[]Job](t, dir, "GET", "/projects/demo/jobs", nil); len(jobs) != 0 {
		t.Fatalf("rejected submissions unexpectedly queued jobs: %+v", jobs)
	}
}

type usageTestRunner struct {
	run func(ctx context.Context, j Job) (*Review, error)
}

func (r usageTestRunner) Profile(string, string) (Profile, error) {
	return Profile{Pin: "pin-usage", Mode: "standing", Repository: "owner/repo", RepositoryID: 1, TargetBranch: "main", Model: "gpt-6.2-sol", Allowed: true, AttemptLimit: 10, AttemptsRemaining: 10}, nil
}

func (r usageTestRunner) Run(ctx context.Context, _ Project, j Job, _ func(string) error) (*Review, error) {
	return r.run(ctx, j)
}

func TestInferenceAnalyticsRetentionAcrossFailureCancelAndRestart(t *testing.T) {
	dir := shortTestDir(t)
	i64 := func(v int64) *int64 { return &v }
	f64 := func(v float64) *float64 { return &v }

	mode := "complete"
	inFlight := make(chan struct{})
	release := make(chan struct{})
	runner := usageTestRunner{run: func(ctx context.Context, _ Job) (*Review, error) {
		_ = execution.Mark(ctx, execution.Admission, execution.Passed)
		switch mode {
		case "complete":
			_ = execution.Record(ctx, execution.Event{Stage: execution.Provider, Outcome: execution.Dispatched})
			_ = execution.Record(ctx, execution.Event{Stage: execution.Provider, Outcome: execution.Forwarded})
			_ = execution.RecordUsage(ctx, execution.InferenceUsage{
				Model:                "gpt-6.2-sol",
				ReasoningEffort:      "medium",
				RequestsDispatched:   2,
				ResponsesCompleted:   2,
				UsageStatus:          execution.UsageComplete,
				InputTokens:          i64(20000),
				CachedInputTokens:    i64(15000),
				UncachedInputTokens:  i64(5000),
				OutputTokens:         i64(1000),
				ReasoningTokens:      i64(250),
				TotalTokens:          i64(21000),
				InputCacheHitRate:    f64(0.75),
				ContextWindowTokens:  i64(272000),
				CurrentContextTokens: i64(12000),
				PeakContextTokens:    i64(18000),
				RateLimits: &execution.ProviderRateLimits{
					LimitID: "codex",
					Primary: &execution.RateLimitWindow{UsedPercent: f64(32.0), WindowMinutes: i64(300)},
				},
			})
			return &Review{Kind: "draft", URL: "https://github.com/owner/repo/pull/42"}, nil
		case "quota":
			_ = execution.Record(ctx, execution.Event{Stage: execution.Provider, Outcome: execution.Dispatched})
			_ = execution.RecordUsage(ctx, execution.InferenceUsage{
				Model:               "gpt-6.2-sol",
				RequestsDispatched:  2,
				ResponsesCompleted:  1,
				ResponsesFailed:     1,
				UsageStatus:         execution.UsagePartial,
				InputTokens:         i64(8000),
				CachedInputTokens:   i64(4000),
				UncachedInputTokens: i64(4000),
				OutputTokens:        i64(400),
				TotalTokens:         i64(8400),
				InputCacheHitRate:   f64(0.5),
				PeakContextTokens:   i64(8400),
				QuotaErrorCode:      "subscription_sharing_usage_limit_exceeded",
			})
			_ = execution.Record(ctx, execution.Event{Stage: execution.Provider, Outcome: execution.Failed, Reason: execution.ProviderUsageExhausted, HTTPStatus: 200})
			return nil, errors.New("subscription provider usage limit reached")
		case "cancel":
			_ = execution.Record(ctx, execution.Event{Stage: execution.Provider, Outcome: execution.Dispatched})
			// 2 dispatched, 1 completed (1 still in flight when canceled)
			_ = execution.RecordUsage(ctx, execution.InferenceUsage{
				Model:               "gpt-6.2-sol",
				RequestsDispatched:  2,
				ResponsesCompleted:  1,
				UsageStatus:         execution.UsageComplete,
				InputTokens:         i64(5000),
				CachedInputTokens:   i64(2500),
				UncachedInputTokens: i64(2500),
				OutputTokens:        i64(200),
				TotalTokens:         i64(5200),
				InputCacheHitRate:   f64(0.5),
			})
			close(inFlight)
			<-ctx.Done()
			return nil, ctx.Err()
		case "interrupt":
			_ = execution.Record(ctx, execution.Event{Stage: execution.Provider, Outcome: execution.Dispatched})
			_ = execution.RecordUsage(ctx, execution.InferenceUsage{
				Model:              "gpt-6.2-sol",
				RequestsDispatched: 2,
				ResponsesCompleted: 1,
				UsageStatus:        execution.UsageComplete,
				InputTokens:        i64(4000),
				OutputTokens:       i64(100),
				TotalTokens:        i64(4100),
			})
			close(release)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return nil, nil
	}}

	stop := startControl(t, dir, runner)
	request[ProjectView](t, dir, "POST", "/projects", map[string]string{"id": "demo"})
	request[ProjectView](t, dir, "POST", "/projects/demo/resume", nil)

	// 1. Successful job persists full analytics and duration.
	j1 := request[Job](t, dir, "POST", "/projects/demo/jobs", map[string]string{"task": "complete task"})
	waitStatus(t, dir, "/projects/demo/jobs/"+j1.ID, Succeeded)
	j1 = request[Job](t, dir, "GET", "/projects/demo/jobs/"+j1.ID, nil)
	if j1.Inference == nil || j1.Inference.UsageStatus != execution.UsageComplete || *j1.Inference.TotalTokens != 21000 || j1.DurationSeconds == nil {
		t.Fatalf("unexpected completed job analytics: %+v", j1)
	}

	// 2. Quota-exhausted job preserves failure reason, quota code, and partial tokens.
	mode = "quota"
	j2 := request[Job](t, dir, "POST", "/projects/demo/jobs", map[string]string{"task": "quota task"})
	waitStatus(t, dir, "/projects/demo/jobs/"+j2.ID, Failed)
	j2 = request[Job](t, dir, "GET", "/projects/demo/jobs/"+j2.ID, nil)
	if j2.Failure == nil || j2.Failure.Reason != execution.ProviderUsageExhausted ||
		j2.Inference == nil || j2.Inference.QuotaErrorCode != "subscription_sharing_usage_limit_exceeded" ||
		*j2.Inference.TotalTokens != 8400 || j2.Inference.UsageStatus != execution.UsagePartial {
		t.Fatalf("unexpected quota-exhausted job analytics: %+v", j2)
	}

	// 3. Canceled job mid-flight retains tokens and downgrades in-flight complete status to partial.
	mode = "cancel"
	j3 := request[Job](t, dir, "POST", "/projects/demo/jobs", map[string]string{"task": "cancel task"})
	<-inFlight
	request[Job](t, dir, "POST", "/projects/demo/jobs/"+j3.ID+"/cancel", nil)
	waitStatus(t, dir, "/projects/demo/jobs/"+j3.ID, Canceled)
	j3 = request[Job](t, dir, "GET", "/projects/demo/jobs/"+j3.ID, nil)
	if j3.Inference == nil || *j3.Inference.TotalTokens != 5200 || j3.Inference.UsageStatus != execution.UsagePartial {
		t.Fatalf("canceled job did not retain partial analytics: %+v", j3.Inference)
	}

	// 4. Daemon restart during active job preserves analytics and marks interrupted job partial.
	mode = "interrupt"
	j4 := request[Job](t, dir, "POST", "/projects/demo/jobs", map[string]string{"task": "restart task"})
	<-release
	stop()

	stop = startControl(t, dir, runner)
	defer stop()
	j4After := request[Job](t, dir, "GET", "/projects/demo/jobs/"+j4.ID, nil)
	if j4After.Status != Interrupted || j4After.Inference == nil || *j4After.Inference.TotalTokens != 4100 ||
		j4After.Inference.UsageStatus != execution.UsagePartial {
		t.Fatalf("restarted job did not preserve partial analytics: %+v", j4After)
	}

	// 5. Project inspect aggregates all retained jobs honestly.
	pv := request[ProjectView](t, dir, "GET", "/projects/demo", nil)
	if pv.Usage == nil || pv.Usage.JobsTotal != 4 || pv.Usage.JobsWithInference != 4 ||
		pv.Usage.RequestsDispatched != 8 || pv.Usage.ResponsesCompleted != 5 || pv.Usage.ResponsesFailed != 1 ||
		pv.Usage.TotalTokens == nil || *pv.Usage.TotalTokens != 38700 ||
		pv.Usage.PeakContextTokens == nil || *pv.Usage.PeakContextTokens != 18000 ||
		pv.Usage.UsageStatus != execution.UsagePartial ||
		pv.Usage.LatestRateLimits == nil || pv.Usage.LatestRateLimits.Primary == nil || *pv.Usage.LatestRateLimits.Primary.UsedPercent != 32.0 {
		t.Fatalf("unexpected project aggregate usage: %+v", pv.Usage)
	}
}
