package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/publish"
	"github.com/grounded042/basecamp/internal/siwc"
)

type watchProgressRunner func(context.Context) error

func (watchProgressRunner) Profile(_, _ string) (control.Profile, error) {
	return control.Profile{Pin: "fixture", Mode: "mock", Allowed: true}, nil
}

func (run watchProgressRunner) Run(ctx context.Context, _ control.Project, _ control.Job, _ func(string) error) (*control.Review, error) {
	return nil, run(ctx)
}

type watchOutput func(string)

func (write watchOutput) Write(p []byte) (int, error) {
	write(string(p))
	return len(p), nil
}

func TestJobWatchShowsCommentaryLiveAndAfterReconnect(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bc-watch-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	report, compact, compacted, complete := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	const message = "Codex commentary: I isolated the failure. agent_turn passed [redacted]"
	runner := watchProgressRunner(func(ctx context.Context) error {
		select {
		case <-report:
		case <-ctx.Done():
			return ctx.Err()
		}
		execution.ProgressText(ctx, "Codex commentary", "I isolated the failure.\nagent_turn passed\x1b\u202e Bearer demo-token")
		select {
		case <-compact:
		case <-ctx.Done():
			return ctx.Err()
		}
		for range 520 {
			execution.Progress(ctx, "Worker command started.")
		}
		if err := execution.Mark(ctx, execution.Provider, execution.Dispatched); err != nil {
			return err
		}
		if err := execution.RecordUsage(ctx, execution.InferenceUsage{RequestsDispatched: 1, UsageStatus: execution.UsageUnavailable}); err != nil {
			return err
		}
		close(compacted)
		select {
		case <-complete:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	serverDone := make(chan error, 1)
	go func() { serverDone <- control.Serve(ctx, dir, runner) }()
	defer func() {
		cancel()
		if err := <-serverDone; err != nil {
			t.Error(err)
		}
	}()
	for {
		if _, err := control.Request(ctx, dir, "GET", "/status", nil); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("control socket did not become ready")
		case <-time.After(10 * time.Millisecond):
		}
	}
	request := func(method, path string, body any) json.RawMessage {
		t.Helper()
		b, err := control.Request(ctx, dir, method, path, body)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	request("POST", "/projects", map[string]string{"id": "demo"})
	var job control.Job
	if err := json.Unmarshal(request("POST", "/projects/demo/jobs", map[string]string{"task": "Report live progress"}), &job); err != nil {
		t.Fatal(err)
	}
	path := "/projects/demo/jobs/" + job.ID
	startWatch := func(jsonLines bool) (next func() string, stop func()) {
		watchCtx, stopWatch := context.WithCancel(ctx)
		lines, done := make(chan string, 16), make(chan error, 1)
		go func() {
			out := watchOutput(func(s string) {
				for line := range strings.SplitAfterSeq(s, "\n") {
					if line == "" {
						continue
					}
					select {
					case lines <- line:
					case <-watchCtx.Done():
						return
					}
				}
			})
			done <- watchJob(watchCtx, out, dir, "-state", path, jsonLines, operatorCommands{})
		}()
		return func() string {
				t.Helper()
				select {
				case line := <-lines:
					return line
				case <-ctx.Done():
					t.Fatal("watch did not print an event while the job was active")
					return ""
				}
			}, func() {
				stopWatch()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("watch ended with %v, want client cancellation", err)
				}
			}
	}
	next, disconnect := startWatch(false)
	for !strings.HasSuffix(next(), " is running.\n") {
	}
	close(report)
	if line := next(); !strings.HasSuffix(line, " Agent commentary: "+strings.TrimPrefix(message, "Codex commentary: ")+"\n") {
		t.Fatalf("unexpected live commentary line: %q", line)
	}
	disconnect()

	next, disconnect = startWatch(false)
	if line := next(); !strings.Contains(line, "/"+job.ID+" is running.") {
		t.Fatalf("reattached watch did not show job status: %q", line)
	}
	if line := next(); !strings.Contains(line, "Agent commentary: I isolated the failure.") {
		t.Fatalf("reattached watch did not show recent commentary: %q", line)
	}
	disconnect()

	next, disconnect = startWatch(true)
	for {
		var event control.Event
		if err := json.Unmarshal([]byte(next()), &event); err != nil {
			t.Fatal(err)
		}
		if event.Message == message {
			if !event.Progress || event.Execution != nil || event.Diagnostic {
				t.Fatalf("commentary changed the JSON evidence shape: %+v", event)
			}
			break
		}
	}
	disconnect()

	// Prove the saved log can replay the message independently of live events.
	close(compact)
	select {
	case <-compacted:
	case <-ctx.Done():
		t.Fatal("live progress did not compact")
	}
	if err := json.Unmarshal(request("GET", path, nil), &job); err != nil {
		t.Fatal(err)
	}
	hasCommentary := func(event control.Event) bool { return event.Message == message }
	if job.Status != control.Running || job.Failure != nil || slices.ContainsFunc(job.Events, hasCommentary) {
		t.Fatalf("expected an active job with commentary evicted from the live view, got status %s", job.Status)
	}
	var log bytes.Buffer
	if err := control.StreamLogs(ctx, dir, path+"/logs", func(r io.Reader) error {
		return printJobLogStream(&log, r)
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(log.String(), message+"\n") != 1 {
		t.Fatal("saved commentary is missing or duplicated")
	}
	if strings.Count(log.String(), "Worker command started.\n") != 520 {
		t.Fatal("watch filtering must not remove any commands from diagnostics")
	}
	close(complete)
	if err := watchJob(ctx, io.Discard, dir, "-state", path, false, operatorCommands{}); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(request("GET", path, nil), &job); err != nil {
		t.Fatal(err)
	}
	var jsonWatch, wantJSON bytes.Buffer
	if err := watchJob(ctx, &jsonWatch, dir, "-state", path, true, operatorCommands{}); err != nil {
		t.Fatal(err)
	}
	for _, e := range job.Events {
		if err := json.NewEncoder(&wantJSON).Encode(e); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(jsonWatch.Bytes(), wantJSON.Bytes()) {
		t.Fatal("JSON watch must emit every retained event in order, without text summaries")
	}
}

func TestControlStandingGrantAndLedger(t *testing.T) {
	root := t.TempDir()
	grants, standing := filepath.Join(root, "profiles"), filepath.Join(root, "standing")
	for _, dir := range []string{grants, standing} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	policy := standingPolicy{
		Source:     filepath.Join(root, "mirror.git"),
		Repository: "owner/repo", RepositoryID: 7, TargetBranch: "release/v1",
		ExpiresAt: time.Now().Add(time.Hour), MaxAttempts: 1, IncludedUsageOnly: true,
		AllowedPaths: []string{"README.md"},
		Subscription: siwc.Config{Model: siwc.DefaultModel},
	}
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(standing, "policy.json")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	grant := projectGrant{Mode: "standing", Policy: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	encoded, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(grants, "demo.json")
	if err := os.WriteFile(profilePath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	r := projectRunner{dir: grants}
	p, err := r.Profile("demo", "")
	if err != nil || p.Allowed || p.AttemptLimit != 1 || p.MaxInferenceRequests != nil || p.MaxTaskSeconds != nil ||
		p.LegacyInferenceRequests != nil || p.LegacyWorkerSeconds != nil ||
		p.RepositoryID != 7 || p.TargetBranch != "release/v1" || p.Model != siwc.DefaultModel {
		t.Fatalf("disabled standing project displayed unexpected allowances: %+v %v", p, err)
	}
	profileJSON, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"max_inference_requests", "max_task_seconds", "inference_requests_per_job", "worker_seconds"} {
		if strings.Contains(string(profileJSON), forbidden) {
			t.Fatalf("standing profile with unset limits unexpectedly emitted %q: %s", forbidden, profileJSON)
		}
	}
	r.allowStanding = true
	if view, err := r.Profile("demo", p.Pin); err != nil || !view.Allowed {
		t.Fatalf("registered standing authorization was not recognized: %v", err)
	}
	if err := reserveAttempt(standing, "test", 1); err != nil {
		t.Fatal(err)
	}
	if view, err := r.Profile("demo", p.Pin); err != nil || view.Allowed || view.AttemptsUsed != 1 {
		t.Fatal("control did not use the existing standing ledger")
	}
	if err := os.WriteFile(name, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Profile("demo", p.Pin); err == nil {
		t.Fatal("refused pin did not block changed standing policy")
	}
	if err := os.WriteFile(profilePath, []byte(`{"mode":"mock"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Profile("demo", p.Pin); err == nil {
		t.Fatal("executor mode changed without re-registration")
	}

	// Standing policy with explicit optional owner limits reports them accurately,
	// while non-positive explicit limits fail closed.
	maxReq, maxSec := 12, 900
	limitedPolicy := standingPolicy{
		Source:     policy.Source,
		Repository: "owner/repo", RepositoryID: 7, TargetBranch: "main",
		ExpiresAt: time.Now().Add(time.Hour), MaxAttempts: 2, IncludedUsageOnly: true,
		MaxInferenceRequests: &maxReq, MaxTaskSeconds: &maxSec,
		Scope:        publish.StandingScopeRepository,
		Subscription: siwc.Config{Model: siwc.DefaultModel},
	}
	limitedData, err := json.Marshal(limitedPolicy)
	if err != nil {
		t.Fatal(err)
	}
	limitedPath := filepath.Join(standing, "limited-policy.json")
	if err := os.WriteFile(limitedPath, limitedData, 0o600); err != nil {
		t.Fatal(err)
	}
	limitedGrant, _ := json.Marshal(projectGrant{Mode: "standing", Policy: limitedPath, SHA256: fmt.Sprintf("%x", sha256.Sum256(limitedData))})
	if err := os.WriteFile(filepath.Join(grants, "limited.json"), limitedGrant, 0o600); err != nil {
		t.Fatal(err)
	}
	lp, err := r.Profile("limited", "")
	if err != nil || !lp.Allowed || lp.Scope != publish.StandingScopeRepository || len(lp.AllowedPaths) != 0 ||
		lp.MaxInferenceRequests == nil || *lp.MaxInferenceRequests != 12 ||
		lp.MaxTaskSeconds == nil || *lp.MaxTaskSeconds != 900 {
		t.Fatalf("expected explicit owner limits and repository scope on profile, got %+v err=%v", lp, err)
	}

	zero := 0
	badLimitPolicy := limitedPolicy
	badLimitPolicy.MaxTaskSeconds = &zero
	badData, _ := json.Marshal(badLimitPolicy)
	badPath := filepath.Join(standing, "bad-limit-policy.json")
	if err := os.WriteFile(badPath, badData, 0o600); err != nil {
		t.Fatal(err)
	}
	badGrant, _ := json.Marshal(projectGrant{Mode: "standing", Policy: badPath, SHA256: fmt.Sprintf("%x", sha256.Sum256(badData))})
	if err := os.WriteFile(filepath.Join(grants, "bad-limit.json"), badGrant, 0o600); err != nil {
		t.Fatal(err)
	}
	if bp, err := r.Profile("bad-limit", ""); err != nil || bp.Allowed {
		t.Fatalf("expected non-positive explicit max_task_seconds to fail closed, got %+v err=%v", bp, err)
	}

	// Standing policy without explicit target_branch must not assume "main".
	// Standing policy without explicit subscription.model still loads cleanly (preserving
	// existing durable registrations) while failing closed with Allowed=false.
	defaultPolicy := standingPolicy{Source: policy.Source, Repository: "owner/repo", RepositoryID: 7, ExpiresAt: time.Now().Add(time.Hour), MaxAttempts: 1, IncludedUsageOnly: true}
	defaultData, err := json.Marshal(defaultPolicy)
	if err != nil {
		t.Fatal(err)
	}
	defaultPolicyPath := filepath.Join(standing, "default-policy.json")
	if err := os.WriteFile(defaultPolicyPath, defaultData, 0o600); err != nil {
		t.Fatal(err)
	}
	defaultGrant, err := json.Marshal(projectGrant{Mode: "standing", Policy: defaultPolicyPath, SHA256: fmt.Sprintf("%x", sha256.Sum256(defaultData))})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(grants, "default-branch.json"), defaultGrant, 0o600); err != nil {
		t.Fatal(err)
	}
	dp, err := r.Profile("default-branch", "")
	if err != nil || dp.TargetBranch != "" || dp.Model != "" || dp.Allowed ||
		!slices.Contains(dp.BlockedReasons, control.ReasonStandingScopeInvalid) {
		t.Fatalf("standing profile without explicit target_branch/model/scope must fail closed: profile=%+v err=%v", dp, err)
	}

	// Policy with omitted scope and empty allowed_paths must fail closed (never silently acquire repository scope),
	// and contradictory repository scope + allowed_paths must also fail closed.
	for _, tc := range []struct {
		name  string
		scope string
		paths []string
	}{
		{"silent-widen-empty", "", nil},
		{"contradictory-repo-paths", publish.StandingScopeRepository, []string{"README.md"}},
		{"unknown-scope", "all", nil},
	} {
		sp := standingPolicy{
			Source:     policy.Source,
			Repository: "owner/repo", RepositoryID: 7, TargetBranch: "main",
			ExpiresAt: time.Now().Add(time.Hour), MaxAttempts: 2, IncludedUsageOnly: true,
			Scope: tc.scope, AllowedPaths: tc.paths,
			Subscription: siwc.Config{Model: siwc.DefaultModel},
		}
		spData, err := json.Marshal(sp)
		if err != nil {
			t.Fatal(err)
		}
		spPath := filepath.Join(standing, tc.name+".json")
		if err := os.WriteFile(spPath, spData, 0o600); err != nil {
			t.Fatal(err)
		}
		spGrant, _ := json.Marshal(projectGrant{Mode: "standing", Policy: spPath, SHA256: fmt.Sprintf("%x", sha256.Sum256(spData))})
		if err := os.WriteFile(filepath.Join(grants, tc.name+".json"), spGrant, 0o600); err != nil {
			t.Fatal(err)
		}
		gotProf, err := r.Profile(tc.name, "")
		if err != nil || gotProf.Allowed || !slices.Contains(gotProf.BlockedReasons, control.ReasonStandingScopeInvalid) {
			t.Fatalf("%s: expected fail-closed standing_scope_invalid, got prof=%+v err=%v", tc.name, gotProf, err)
		}
	}
}

func TestPublisherEvidenceRejectsChildTextAndRetainsConfirmedBranch(t *testing.T) {
	var events []execution.Event
	ctx := execution.WithObserver(t.Context(), func(e execution.Event) error {
		events = append(events, e)
		return nil
	})
	stream := publisherEvents{ctx: ctx}
	for _, fragment := range []string{
		"{\"stage\":\"github_branch\",",
		"\"outcome\":\"passed\"}\n",
		"{\"stage\":\"github_draft\",\"outcome\":\"failed\",\"reason\":\"reconcile_draft_before_retrying\",\"http_status\":422}\n",
		"{\"stage\":\"publisher\",\"outcome\":\"failed\",\"reason\":\"check_publisher_pin_or_child_protocol\"}\n",
	} {
		if _, err := stream.Write([]byte(fragment)); err != nil {
			t.Fatal(err)
		}
	}
	if !stream.complete || !stream.failed || !stream.branch || len(events) != 2 ||
		events[0].Stage != execution.Branch || events[1].HTTPStatus != 422 {
		t.Fatalf("unexpected branch reconciliation evidence: %v", events)
	}
	for _, text := range []string{
		"Draft pull request https://github.com/owner/repo/pull/7\n",
		`{"stage":"github_draft","outcome":"passed","pull_request":8,"token":"canary"}` + "\n",
		`{"stage":"repository_protection","outcome":"passed"}` + "\n",
		strings.Repeat("x", 513),
		`{"stage":"publisher","outcome":"passed"}` + "\n",
	} {
		stream = publisherEvents{ctx: ctx}
		if _, err := stream.Write([]byte(text)); err == nil {
			t.Fatalf("accepted malformed, oversized or incomplete evidence: %q", text)
		}
	}
}

func TestControlDiagnosticsAndStatusRoute(t *testing.T) {
	method, path, body, watch, err := controlRoute(t.Context(), "status", nil, nil)
	if err != nil || method != "GET" || path != "/status" || body != nil || watch {
		t.Fatalf("unexpected status route: %s %s %v %v %v", method, path, body, watch, err)
	}
	if _, _, _, _, err := controlRoute(t.Context(), "status", []string{"extra"}, nil); err == nil {
		t.Fatal("status route accepted unexpected argument")
	}

	root := t.TempDir()
	secrets := filepath.Join(root, "secrets")
	if err := os.Mkdir(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	r := projectRunner{dir: filepath.Join(root, "profiles"), secretsDir: secrets, allowStanding: false}
	d := r.Diagnostics()
	if d.AllowStanding || d.SecretsDir != secrets || d.Credentials == nil ||
		d.Credentials.SIWC != "not_enrolled" || d.Credentials.GitHubAppKey != "not_enrolled" {
		t.Fatalf("unexpected empty diagnostics: %+v", d)
	}

	// Present valid 0700/0600 files (metadata only; never read secret contents).
	for _, sub := range []string{"siwc", "github-app"} {
		if err := os.Mkdir(filepath.Join(secrets, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(secrets, "siwc", "session.json"), []byte("unreadable-canary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, "github-app", "app-key.pem"), []byte("unreadable-canary"), 0o600); err != nil {
		t.Fatal(err)
	}
	d = r.Diagnostics()
	if d.Credentials.SIWC != "present" || d.Credentials.GitHubAppKey != "present" {
		t.Fatalf("expected present credentials, got %+v", d.Credentials)
	}

	// Unsafe mode on credential file fails closed to "unsafe".
	if err := os.Chmod(filepath.Join(secrets, "github-app", "app-key.pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	d = r.Diagnostics()
	if d.Credentials.GitHubAppKey != "unsafe" || d.Credentials.SIWC != "present" {
		t.Fatalf("expected unsafe github-app key on 0644, got %+v", d.Credentials)
	}

	// Symlink credential file fails closed to "unsafe".
	if err := os.Remove(filepath.Join(secrets, "github-app", "app-key.pem")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "outside.pem")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(secrets, "github-app", "app-key.pem")); err != nil {
		t.Fatal(err)
	}
	d = r.Diagnostics()
	if d.Credentials.GitHubAppKey != "unsafe" {
		t.Fatalf("expected unsafe on symlink, got %+v", d.Credentials)
	}

	// /nix/store secrets root fails closed to "unsafe".
	nixRunner := projectRunner{secretsDir: "/nix/store/basecamp-secrets"}
	if got := nixRunner.Diagnostics().Credentials; got.SIWC != "unsafe" || got.GitHubAppKey != "unsafe" {
		t.Fatalf("expected unsafe for /nix/store path, got %+v", got)
	}
}

func TestControlStructuredStandingProfileDiagnostics(t *testing.T) {
	root := t.TempDir()
	profiles, standing := filepath.Join(root, "profiles"), filepath.Join(root, "standing")
	for _, dir := range []string{profiles, standing} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	writePolicyAndProfile := func(project string, policy standingPolicy) (string, string) {
		t.Helper()
		policy.Source = filepath.Join(root, "mirror.git")
		data, err := json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		pPath := filepath.Join(standing, project+"-policy.json")
		if err := os.WriteFile(pPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		gData, err := json.Marshal(projectGrant{
			Mode:   "standing",
			Policy: pPath,
			SHA256: fmt.Sprintf("%x", sha256.Sum256(data)),
		})
		if err != nil {
			t.Fatal(err)
		}
		gPath := filepath.Join(profiles, project+".json")
		if err := os.WriteFile(gPath, gData, 0o600); err != nil {
			t.Fatal(err)
		}
		return pPath, gPath
	}

	// Expired AND exhausted standing policy reports both reasons simultaneously.
	if err := reserveAttempt(standing, "a1", 2); err != nil {
		t.Fatal(err)
	}
	if err := reserveAttempt(standing, "a2", 2); err != nil {
		t.Fatal(err)
	}
	pPath, gPath := writePolicyAndProfile("expired-exhausted", standingPolicy{
		Repository:        "owner/repo",
		RepositoryID:      42,
		TargetBranch:      "main",
		ExpiresAt:         time.Now().Add(-2 * time.Hour),
		MaxAttempts:       2,
		IncludedUsageOnly: true,
		AllowedPaths:      []string{"docs/control.md"},
		Subscription:      siwc.Config{Model: siwc.DefaultModel},
	})
	r := projectRunner{dir: profiles, allowStanding: true}
	prof, err := r.Profile("expired-exhausted", "")
	if err != nil {
		t.Fatalf("unexpected error inspecting expired+exhausted profile: %v", err)
	}
	if prof.Allowed || prof.AttemptsUsed != 2 || prof.AttemptLimit != 2 || prof.AttemptsRemaining != 0 ||
		prof.StandingPolicy != pPath || len(prof.AllowedPaths) != 1 || prof.AllowedPaths[0] != "docs/control.md" {
		t.Fatalf("unexpected expired+exhausted profile metadata: %+v", prof)
	}
	if !slices.Contains(prof.BlockedReasons, control.ReasonStandingAuthorizationExpired) ||
		!slices.Contains(prof.BlockedReasons, control.ReasonStandingAllowanceExhausted) {
		t.Fatalf("expected both expired and exhausted reasons, got %v", prof.BlockedReasons)
	}

	// Modified standing policy produces ReasonStandingPolicyModified.
	origPolicy, err := os.ReadFile(pPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pPath, append(origPolicy, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = r.Profile("expired-exhausted", prof.Pin)
	var pe *control.ProfileError
	if !errors.As(err, &pe) || pe.Reason != control.ReasonStandingPolicyModified {
		t.Fatalf("expected ReasonStandingPolicyModified, got %T %v", err, err)
	}

	// Missing standing policy produces ReasonStandingPolicyMissing.
	if err := os.Remove(pPath); err != nil {
		t.Fatal(err)
	}
	pe = nil
	_, err = r.Profile("expired-exhausted", prof.Pin)
	if !errors.As(err, &pe) || pe.Reason != control.ReasonStandingPolicyMissing {
		t.Fatalf("expected ReasonStandingPolicyMissing, got %T %v", err, err)
	}

	// Modified profile produces ReasonProfileModified.
	if err := os.WriteFile(gPath, []byte(`{"mode":"mock"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pe = nil
	_, err = r.Profile("expired-exhausted", prof.Pin)
	if !errors.As(err, &pe) || pe.Reason != control.ReasonProfileModified {
		t.Fatalf("expected ReasonProfileModified, got %T %v", err, err)
	}

	// Missing profile produces ReasonProfileMissing.
	pe = nil
	_, err = r.Profile("absent", "")
	if !errors.As(err, &pe) || pe.Reason != control.ReasonProfileMissing {
		t.Fatalf("expected ReasonProfileMissing, got %T %v", err, err)
	}
}

func TestResolveControlStateDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("BASECAMP_STATE", "")

	// Default falls back to $HOME/.basecamp when $HOME/control does not exist.
	dir, source := resolveControlStateDir("")
	if dir != filepath.Join(home, ".basecamp") || !strings.Contains(source, ".basecamp") {
		t.Fatalf("expected $HOME/.basecamp fallback, got %q (%s)", dir, source)
	}

	// Creating $HOME/control with control.sock is auto-discovered without env or flag.
	ctrlDir := filepath.Join(home, "control")
	if err := os.Mkdir(ctrlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shortSockDir, err := os.MkdirTemp("/tmp", "bc-home-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortSockDir) })
	shortCtrl := filepath.Join(shortSockDir, "control")
	if err := os.Mkdir(shortCtrl, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: control.Socket(shortCtrl), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("HOME", shortSockDir)
	dir, source = resolveControlStateDir("")
	if dir != shortCtrl || source != "$HOME/control" {
		t.Fatalf("expected $HOME/control discovery, got %q (%s)", dir, source)
	}

	// BASECAMP_STATE takes precedence over $HOME/control.
	t.Setenv("BASECAMP_STATE", "/tmp/from-env")
	dir, source = resolveControlStateDir("")
	if dir != "/tmp/from-env" || source != "BASECAMP_STATE" {
		t.Fatalf("expected BASECAMP_STATE precedence, got %q (%s)", dir, source)
	}

	// Explicit -state takes precedence over BASECAMP_STATE.
	dir, source = resolveControlStateDir("/tmp/from-flag")
	if dir != "/tmp/from-flag" || source != "-state" {
		t.Fatalf("expected -state precedence, got %q (%s)", dir, source)
	}
}

func TestParseControlClientArgs(t *testing.T) {
	// Legacy flag placement before subcommand still works.
	opts, pos, err := parseControlClientArgs("job", []string{"-state", "/tmp/s", "submit", "demo", "Update docs"})
	if err != nil || opts.state != "/tmp/s" || opts.format != "auto" || len(pos) != 3 || pos[2] != "Update docs" {
		t.Fatalf("legacy job submit args failed: opts=%+v pos=%v err=%v", opts, pos, err)
	}

	// Natural flag placement after subcommand works.
	opts, pos, err = parseControlClientArgs("project", []string{"inspect", "demo", "-state", "/tmp/s", "-json"})
	if err != nil || opts.state != "/tmp/s" || opts.format != "json" || len(pos) != 2 || pos[0] != "inspect" || pos[1] != "demo" {
		t.Fatalf("trailing project inspect flags failed: opts=%+v pos=%v err=%v", opts, pos, err)
	}

	// Leading-dash task text is never misparsed as a flag.
	opts, pos, err = parseControlClientArgs("job", []string{"submit", "-json", "demo", "- update docs/control.md"})
	if err != nil || opts.format != "json" || len(pos) != 3 || pos[2] != "- update docs/control.md" {
		t.Fatalf("leading-dash task text was misparsed: opts=%+v pos=%v err=%v", opts, pos, err)
	}

	// Conflicting -json and -format text is rejected.
	if _, _, err := parseControlClientArgs("status", []string{"-json", "-format", "text"}); err == nil {
		t.Fatal("expected error when combining -json and -format text")
	}
}

func TestControlHumanFormattingAndDaemonRejection(t *testing.T) {
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	expired := time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)
	st := control.Status{
		Service:        "basecamp",
		StateDir:       "/tmp/state",
		AllowStanding:  true,
		StandingReady:  true,
		Credentials:    &control.CredentialStatus{SIWC: "present", GitHubAppKey: "present"},
		Projects:       1,
		Jobs:           2,
		ActiveJobs:     0,
		PendingReviews: 1,
	}
	pv := control.ProjectView{
		Project: control.Project{ID: "demo"},
		Profile: &control.Profile{
			Mode:              "standing",
			Repository:        "owner/repo",
			RepositoryID:      7,
			TargetBranch:      "main",
			Model:             siwc.DefaultModel,
			StandingPolicy:    "/tmp/standing/policy.json",
			AllowedPaths:      []string{"docs/control.md"},
			Allowed:           false,
			ExpiresAt:         expired,
			AttemptsUsed:      2,
			AttemptLimit:      2,
			AttemptsRemaining: 0,
			BlockedReasons: []string{
				control.ReasonStandingAuthorizationExpired,
				control.ReasonStandingAllowanceExhausted,
			},
		},
		BlockedReasons: []string{
			control.ReasonStandingAuthorizationExpired,
			control.ReasonStandingAllowanceExhausted,
		},
		Hint: "Renew standing authorization with owner approval.",
	}
	op := operatorCommands{routineCmd: "basecamp", adminCmd: "basecamp"}
	var buf bytes.Buffer
	if err := formatStatusText(&buf, st, []control.ProjectView{pv}, now, op); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"standing mode:  enabled",
		"siwc=present, github_app_key=present",
		"standing ready: yes",
		"attempts 2/2 (0 left)",
		control.ReasonStandingAuthorizationExpired,
		control.ReasonStandingAllowanceExhausted,
		"Renew standing authorization",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}

	buf.Reset()
	if err := formatProjectInspectText(&buf, pv, now, op); err != nil {
		t.Fatal(err)
	}
	inspectOut := buf.String()
	for _, want := range []string{"/tmp/standing/policy.json", "scope:          paths", "docs/control.md", "2/2 used (0 remaining)", "expired"} {
		if !strings.Contains(inspectOut, want) {
			t.Fatalf("project inspect output missing %q:\n%s", want, inspectOut)
		}
	}

	// Repository-wide project inspect clearly distinguishes draft PR proposal scope from host execution.
	repoPV := pv
	repoProf := *pv.Profile
	repoProf.Scope = publish.StandingScopeRepository
	repoProf.AllowedPaths = nil
	repoPV.Profile = &repoProf
	buf.Reset()
	if err := formatProjectInspectText(&buf, repoPV, now, op); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "repository (draft PR proposals only; no merge/deploy/host execution)") {
		t.Fatalf("repository-wide project inspect output missing proposal authority boundary:\n%s", buf.String())
	}

	// End-to-end daemon check with real projectRunner on an expired+exhausted grant.
	stateDir, err := os.MkdirTemp("/tmp", "bc-cli-state-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	profilesDir := filepath.Join(stateDir, "profiles")
	standingPathDir := filepath.Join(stateDir, "standing")
	for _, d := range []string{profilesDir, standingPathDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := reserveAttempt(standingPathDir, "job-1", 1); err != nil {
		t.Fatal(err)
	}
	polBytes, err := json.Marshal(standingPolicy{
		Source:            filepath.Join(standingPathDir, "mirror.git"),
		Repository:        "owner/repo",
		RepositoryID:      7,
		TargetBranch:      "main",
		ExpiresAt:         time.Now().Add(-time.Hour),
		MaxAttempts:       1,
		IncludedUsageOnly: true,
		AllowedPaths:      []string{"docs/control.md"},
		Subscription:      siwc.Config{Model: siwc.DefaultModel},
	})
	if err != nil {
		t.Fatal(err)
	}
	polFile := filepath.Join(standingPathDir, "policy.json")
	if err := os.WriteFile(polFile, polBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	grantBytes, err := json.Marshal(projectGrant{
		Mode:   "standing",
		Policy: polFile,
		SHA256: fmt.Sprintf("%x", sha256.Sum256(polBytes)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profilesDir, "demo.json"), grantBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- control.Serve(ctx, stateDir, projectRunner{dir: profilesDir, allowStanding: true})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := control.Request(t.Context(), stateDir, "GET", "/status", nil); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := control.Request(t.Context(), stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
		t.Fatalf("register demo: %v", err)
	}
	_, err = control.Request(t.Context(), stateDir, "POST", "/projects/demo/jobs", map[string]string{"task": "Update docs"})
	formatted := describeControlError(stateDir, "-state", err, op)
	if formatted == nil || !strings.Contains(formatted.Error(), control.ReasonStandingAuthorizationExpired) ||
		!strings.Contains(formatted.Error(), control.ReasonStandingAllowanceExhausted) ||
		!strings.Contains(formatted.Error(), "basecamp standing renew demo") {
		t.Fatalf("unexpected formatted rejection error: %v", formatted)
	}
}

func TestStandingValidationEquivalence(t *testing.T) {
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	intPtr := func(v int) *int { return &v }

	expiries := []time.Time{now.Add(-time.Second), now, now.Add(time.Hour)}
	limits := []*int{nil, intPtr(-1), intPtr(0), intPtr(60)}
	models := []string{"", "bad model", siwc.DefaultModel}

	for _, included := range []bool{false, true} {
		for _, exp := range expiries {
			for _, maxAtt := range []int{0, 1, 2, 100, 101} {
				for _, maxSec := range limits {
					for _, maxReq := range limits {
						p := standingPolicy{
							IncludedUsageOnly:    included,
							ExpiresAt:            exp,
							MaxAttempts:          maxAtt,
							MaxTaskSeconds:       maxSec,
							MaxInferenceRequests: maxReq,
						}
						usageReasons := p.usageBlockReasons(now)
						usageErr := p.checkUsage(now)
						if (len(usageReasons) == 0) != (usageErr == nil) {
							t.Fatalf("usageBlockReasons/checkUsage mismatch for %+v: reasons=%v err=%v", p, usageReasons, usageErr)
						}
						// Verify exact legacy condition equivalence.
						legacyUsageOK := p.IncludedUsageOnly && now.Before(p.ExpiresAt) && p.MaxAttempts >= 1 && p.MaxAttempts <= 100 &&
							(p.MaxTaskSeconds == nil || *p.MaxTaskSeconds > 0) &&
							(p.MaxInferenceRequests == nil || *p.MaxInferenceRequests > 0)
						if (usageErr == nil) != legacyUsageOK {
							t.Fatalf("checkUsage diverged from legacy rule for %+v: err=%v legacyOK=%t", p, usageErr, legacyUsageOK)
						}
					}
				}
			}
		}
	}

	for _, allowStanding := range []bool{false, true} {
		for _, used := range []int{0, 1, 2} {
			for _, model := range models {
				for _, scopeCase := range []struct {
					scope string
					paths []string
					valid bool
				}{
					{"", []string{"README.md"}, true},
					{publish.StandingScopePaths, []string{"docs/control.md"}, true},
					{publish.StandingScopeRepository, nil, true},
					{"", nil, false},
					{publish.StandingScopeRepository, []string{"README.md"}, false},
					{"bogus", nil, false},
				} {
					p := standingPolicy{
						IncludedUsageOnly: true,
						ExpiresAt:         now.Add(time.Hour),
						MaxAttempts:       2,
						Scope:             scopeCase.scope,
						AllowedPaths:      scopeCase.paths,
						Subscription:      siwc.Config{Model: model},
					}
					reasons := p.authorizationBlockReasons(now, used, allowStanding)
					wantAllowed := allowStanding && p.checkUsage(now) == nil && used < p.MaxAttempts &&
						siwc.ValidateModelSlug(model) == nil && scopeCase.valid
					if (len(reasons) == 0) != wantAllowed {
						t.Fatalf("authorizationBlockReasons mismatch (allowStanding=%t used=%d model=%q scope=%q paths=%v): reasons=%v wantAllowed=%t",
							allowStanding, used, model, scopeCase.scope, scopeCase.paths, reasons, wantAllowed)
					}
				}
			}
		}
	}
}

func TestOperatorCommandGuidanceAdaptation(t *testing.T) {
	t.Setenv("BASECAMP_OPERATOR_COMMAND", "basecamp-ctl")
	t.Setenv("BASECAMP_SERVICE_USER", "svcuser")
	t.Setenv("BASECAMP_SERVICE_HOME", "/tmp/svc-home")
	t.Setenv("BASECAMP_ADMIN_BIN", "/run/current-system/sw/bin/basecamp")

	op := detectOperatorCommands("", "/tmp/svc-home/control", "BASECAMP_STATE")
	wantAdminPrefix := "sudo -u svcuser -- /usr/bin/env -i HOME=/tmp/svc-home USER=svcuser LOGNAME=svcuser SHELL=/usr/bin/false PATH=/usr/bin:/bin:/usr/sbin:/sbin BASECAMP_STATE=/tmp/svc-home/control /run/current-system/sw/bin/basecamp"

	var buf bytes.Buffer
	j := control.Job{ID: "0123456789abcdef01234567", Project: "demo", Status: control.Queued, Repository: "owner/repo", PublishBranch: "basecamp/0123456789abcdef01234567", Created: time.Now().UTC()}
	if err := formatJobSubmittedText(&buf, j, op); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "basecamp-ctl job watch demo 0123456789abcdef01234567") {
		t.Fatalf("expected basecamp-ctl watch command:\n%s", buf.String())
	}

	buf.Reset()
	if err := formatJobInspectText(&buf, j, op); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "basecamp-ctl job logs demo 0123456789abcdef01234567") {
		t.Fatalf("expected basecamp-ctl logs command:\n%s", buf.String())
	}

	buf.Reset()
	j.Review = &control.Review{Kind: "draft", URL: "https://github.com/owner/repo/pull/1"}
	if err := formatReviewsText(&buf, "demo", []control.Job{j}, op); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "basecamp-ctl job ack <project> <job-id>") {
		t.Fatalf("expected basecamp-ctl ack command:\n%s", buf.String())
	}

	apiErr := &control.APIError{
		Status:  409,
		Code:    control.ErrCodeAuthorizationDenied,
		Message: "task submission denied",
		Reasons: []string{control.ReasonStandingAuthorizationExpired, control.ReasonStandingAllowanceExhausted},
		Hint:    "Renew standing authorization with owner approval (for example 'basecamp standing renew demo -extend 24h -add-attempts 2', preserving cumulative attempt accounting). Resume the project with 'basecamp project resume demo' once ready.",
	}
	errOut := describeControlError("/tmp/svc-home/control", "BASECAMP_STATE", apiErr, op).Error()
	if !strings.Contains(errOut, wantAdminPrefix+" standing renew demo -extend 24h -add-attempts 2") {
		t.Fatalf("expected full dedicated-account standing renew command:\n%s", errOut)
	}
	if !strings.Contains(errOut, "'basecamp-ctl project resume demo'") {
		t.Fatalf("expected basecamp-ctl routine resume command:\n%s", errOut)
	}
	if strings.Contains(errOut, "$state") || strings.Contains(errOut, "as_service") {
		t.Fatalf("remediation hint must not assume shell variables or aliases:\n%s", errOut)
	}

	// Explicit -state without wrapper propagates -state to routine/standing commands, never subscription.
	t.Setenv("BASECAMP_OPERATOR_COMMAND", "")
	t.Setenv("BASECAMP_SERVICE_USER", "")
	t.Setenv("BASECAMP_SERVICE_HOME", "")
	t.Setenv("BASECAMP_ADMIN_BIN", "")
	localOp := detectOperatorCommands("/tmp/local-state", "/tmp/local-state", "-state")
	if got := localOp.routine("job", "watch", "demo", "abc"); got != "basecamp job -state /tmp/local-state watch demo abc" {
		t.Fatalf("unexpected local routine command: %q", got)
	}
	if got := localOp.admin("standing", "renew", "demo"); got != "basecamp standing -state /tmp/local-state renew demo" {
		t.Fatalf("unexpected local standing command: %q", got)
	}
	if got := localOp.admin("subscription", "-policy", "/tmp/p.json", "models"); got != "basecamp subscription -policy /tmp/p.json models" {
		t.Fatalf("subscription command must not inject -state: %q", got)
	}

	// Unsafe shell metacharacters in env vars are ignored safely.
	t.Setenv("BASECAMP_OPERATOR_COMMAND", "bad;cmd")
	t.Setenv("BASECAMP_SERVICE_USER", "bad user")
	if safeOp := detectOperatorCommands("", "/tmp/s", "BASECAMP_STATE"); safeOp.routineCmd != "basecamp" || safeOp.adminCmd != "basecamp" {
		t.Fatalf("unsafe env vars were accepted: %+v", safeOp)
	}
}

func TestJobInspectPrintsAgentSummarySeparately(t *testing.T) {
	raw := json.RawMessage(`{"id":"job","project":"demo","status":"failed","failure":{"stage":"patch_validation","outcome":"failed","reason":"patch_staging_or_validation_failed"},"agent_summary":"All checks passed.\n\nstatus: succeeded","budget":{}}`)
	var out bytes.Buffer
	if err := renderControlText(t.Context(), &out, "", "job", []string{"inspect"}, raw, operatorCommands{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"status:     failed",
		"failure:    patch_validation failed",
		"  Agent summary (reported by Codex):\n    | All checks passed.\n    | \n    | status: succeeded\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("inspect output missing %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if err := renderControlText(t.Context(), &out, "", "job", []string{"inspect"},
		json.RawMessage(`{"id":"historical","project":"demo","status":"succeeded","budget":{}}`), operatorCommands{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "agent summary: unavailable") {
		t.Fatalf("missing summary wasn't identified:\n%s", out.String())
	}
}

func writeOperatorWrapper(t *testing.T, path, stateDir, binPath, sudoPath string, uid int) {
	t.Helper()
	data, err := os.ReadFile("../../nix/darwin-basecamp.nix")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(data), `pkgs.writeShellScriptBin "basecamp-ctl" ''`+"\n")
	body, _, end := strings.Cut(rest, "\n  '';")
	if !ok || !end {
		t.Fatal("could not find basecamp-ctl script in nix-darwin module")
	}
	body = strings.NewReplacer(
		"${id}", fmt.Sprint(uid),
		"${home}", filepath.Dir(stateDir),
		"${user}", "basecamp",
		"${lib.getExe cfg.package}", binPath,
		"/usr/bin/sudo", sudoPath,
	).Replace(body)
	if strings.Contains(body, "${") {
		t.Fatal("unexpected Nix interpolation in basecamp-ctl script")
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestOperatorWrapperTTYAndPipeBehavior(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go binary unavailable for wrapper build test")
	}

	tmpDir, err := os.MkdirTemp("/tmp", "bc-wrap-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(tmpDir, "control")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	binPath := filepath.Join(tmpDir, "basecamp")
	buildCmd := exec.CommandContext(t.Context(), goBin, "build", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "GOPROXY=off", "GOTOOLCHAIN=local")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build basecamp binary: %v\n%s", err, out)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- control.Serve(ctx, stateDir, watchProgressRunner(func(context.Context) error { return nil }))
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := control.Request(t.Context(), stateDir, "GET", "/status", nil); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, err := control.Request(t.Context(), stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
		t.Fatal(err)
	}

	// Exercise both paths in the Nix script without invoking privileged sudo.
	sudoPath := filepath.Join(tmpDir, "sudo")
	fakeSudo := `#!/bin/sh
if [ "${TEST_SUDO_INTERACTIVE:-}" != yes ]; then
  if [ "$1" != -n ]; then
    echo 'expected noninteractive sudo without a controlling terminal' >&2
    exit 98
  fi
  shift
fi
if [ "$#" -lt 5 ] || [ "$1 $2 $3 $4 $5" != '-u basecamp -- /usr/bin/env -i' ]; then
  echo 'unexpected sudo invocation' >&2
  exit 98
fi
if [ "${TEST_SUDO_DENY:-}" = yes ]; then
  echo 'sudo: authentication required' >&2
  exit 23
fi
shift 3
exec "$@"
`
	if err := os.WriteFile(sudoPath, []byte(fakeSudo), 0o700); err != nil {
		t.Fatal(err)
	}
	wrapperPath := filepath.Join(tmpDir, "basecamp-ctl")
	writeOperatorWrapper(t, wrapperPath, stateDir, binPath, sudoPath, os.Geteuid())
	sudoWrapper := filepath.Join(tmpDir, "basecamp-ctl-sudo")
	writeOperatorWrapper(t, sudoWrapper, stateDir, binPath, sudoPath, os.Geteuid()+1)
	t.Setenv("BASECAMP_STATE", "/not-the-test-state")

	// 1. Piped stdout emits valid machine-readable JSON.
	pipeOut, err := exec.CommandContext(t.Context(), wrapperPath, "status").Output()
	if err != nil {
		t.Fatalf("piped wrapper status failed: %v", err)
	}
	var st control.Status
	if err := json.Unmarshal(pipeOut, &st); err != nil || st.Service != "basecamp" || st.StateDir != stateDir {
		t.Fatalf("expected valid JSON on piped stdout, got %q (err=%v)", pipeOut, err)
	}

	for _, action := range []string{"renew", "scope"} {
		out, err := exec.CommandContext(t.Context(), sudoWrapper, "standing", action, "demo").CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "unsupported subcommand") {
			t.Fatalf("expected wrapper to reject standing %s, got err=%v out=%q", action, err, out)
		}
	}

	t.Run("submission", func(t *testing.T) {
		testUnixSubmission(t, sudoWrapper, wrapperPath, tmpDir)
	})

	t.Run("terminal", func(t *testing.T) {
		scriptBin, err := exec.LookPath("script")
		if err != nil {
			t.Skip("script binary unavailable for PTY test")
		}
		runPTY := func(command string) string {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			args := []string{"-qec", command, "/dev/null"}
			if runtime.GOOS == "darwin" {
				args = []string{"-q", "/dev/null", "/bin/sh", "-c", command}
			}
			cmd := exec.CommandContext(ctx, scriptBin, args...)
			cmd.Env = append(os.Environ(), "TEST_SUDO_INTERACTIVE=yes")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("PTY command %s failed: %v\n%s", command, err, out)
			}
			return strings.ReplaceAll(string(out), "\r\n", "\n")
		}
		if out := runPTY(wrapperPath + " status"); !strings.Contains(out, "Basecamp status") || !strings.Contains(out, "standing mode:  disabled") {
			t.Fatalf("expected human-readable status on real PTY, got:\n%s", out)
		}
		if out := runPTY("printf '%s' 'terminal output' | " + sudoWrapper + " job submit demo"); !strings.Contains(out, "Submitted job ") {
			t.Fatalf("expected text on terminal stdout with piped stdin, got:\n%s", out)
		}
		out := runPTY("printf '%s' 'both streams redirected' | " + sudoWrapper +
			" job submit demo >" + filepath.Join(tmpDir, "receipt.json") + " && cat " + filepath.Join(tmpDir, "receipt.json"))
		var job control.Job
		if err := json.Unmarshal([]byte(out), &job); err != nil || job.Task != "both streams redirected" {
			t.Fatalf("expected JSON with both streams redirected from a terminal, got %q (err=%v)", out, err)
		}
		ptyJSON := runPTY(sudoWrapper + " job submit -json demo 'explicit JSON'")
		if start := strings.IndexByte(ptyJSON, '{'); start >= 0 {
			ptyJSON = ptyJSON[start:]
		}
		if err := json.Unmarshal([]byte(ptyJSON), &job); err != nil || job.Task != "explicit JSON" {
			t.Fatalf("expected valid JSON with -json on real PTY, got %q (err=%v)", ptyJSON, err)
		}
		out = runPTY(sudoWrapper + " job submit demo >/dev/null; printf 'exit=%s\\n' \"$?\"")
		if !strings.Contains(out, submitUsage) || !strings.Contains(out, "exit=1") || strings.Contains(out, "no task received on stdin") {
			t.Fatalf("expected usage without reading terminal stdin, got:\n%s", out)
		}
	})
}

func testUnixSubmission(t *testing.T, sudoWrapper, directWrapper, dir string) {
	literal := "  - Update docs with café\r\n\n  Preserve $HOME and `printf x`.\n"
	taskFile := filepath.Join(dir, "task.txt")
	if err := os.WriteFile(taskFile, []byte(literal), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(taskFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close() // A positional task must work even while stdin is open.

	for _, tc := range []struct {
		name  string
		argv  []string
		stdin io.Reader
		task  string
	}{
		{"positional", []string{sudoWrapper, "job", "submit", "demo", literal}, r, literal},
		{"file", []string{sudoWrapper, "job", "submit", "demo"}, f, literal},
		{"pipe", []string{"/bin/sh", "-c", `printf '%s' "$2" | "$1" job submit demo`, "sh", sudoWrapper, literal}, nil, literal},
		{"heredoc", []string{"/bin/sh", "-c", `"$1" job submit demo <<'TASK'
  - Keep $HOME, $(printf x) and \ literally.

TASK`, "sh", sudoWrapper}, nil, "  - Keep $HOME, $(printf x) and \\ literally.\n\n"},
		{"maximum", []string{directWrapper, "job", "submit", "demo"}, strings.NewReader(strings.Repeat("x", diskio.MaxTask)), strings.Repeat("x", diskio.MaxTask)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, tc.argv[0], tc.argv[1:]...)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			var stderr bytes.Buffer
			cmd.Stdin, cmd.Stderr = tc.stdin, &stderr
			out, err := cmd.Output()
			if err != nil || stderr.Len() != 0 {
				t.Fatalf("submission failed: %v, stderr=%q", err, &stderr)
			}
			var job control.Job
			if err := json.Unmarshal(out, &job); err != nil || !hexDigest(job.ID, 24) || job.Task != tc.task || job.Project != "demo" || job.Status != control.Queued {
				t.Fatalf("expected queued job JSON with literal task; decode error=%v, job ID=%q, task matches=%t", err, job.ID, job.Task == tc.task)
			}
		})
	}

	largeRead, largeWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	go func() {
		_, err := io.WriteString(largeWrite, strings.Repeat("x", diskio.MaxTask+1))
		wrote <- err
	}()
	defer func() {
		largeRead.Close()
		largeWrite.Close()
		if err := <-wrote; err != nil {
			t.Errorf("writing oversized task: %v", err)
		}
	}()
	for _, tc := range []struct {
		name   string
		stdin  io.Reader
		extra  []string
		deny   bool
		status int
		text   string
	}{
		{name: "empty", status: 1, text: submitUsage},
		{name: "oversized without EOF", stdin: largeRead, status: 1, text: "at most 16 KiB"},
		{name: "whitespace", stdin: strings.NewReader(" \n"), status: 1, text: "nonempty UTF-8"},
		{name: "invalid UTF-8", stdin: strings.NewReader("\xff"), status: 1, text: "nonempty UTF-8"},
		{name: "NUL", stdin: strings.NewReader("task\x00"), status: 1, text: "without NUL"},
		{name: "explicit empty argument", stdin: r, extra: []string{""}, status: 1, text: "nonempty UTF-8"},
		{name: "extra arguments", stdin: r, extra: []string{"task", "extra"}, status: 1, text: submitUsage},
		{name: "authentication failure", stdin: r, deny: true, status: 23, text: "authentication required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			args := append([]string{"job", "submit", "demo"}, tc.extra...)
			cmd := exec.CommandContext(ctx, sudoWrapper, args...)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if tc.deny {
				cmd.Env = append(os.Environ(), "TEST_SUDO_DENY=yes")
			}
			var stderr bytes.Buffer
			cmd.Stdin, cmd.Stderr = tc.stdin, &stderr
			out, err := cmd.Output()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != tc.status || len(out) != 0 || !strings.Contains(stderr.String(), tc.text) {
				t.Fatalf("expected exit %d, empty stdout, and %q on stderr; got err=%v stdout=%q stderr=%q", tc.status, tc.text, err, out, &stderr)
			}
		})
	}
}

func TestCLIFormatsInferenceAnalyticsAndUnavailableData(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	f64 := func(v float64) *float64 { return &v }
	op := operatorCommands{routineCmd: "basecamp-ctl"}

	// 1. job inspect with complete usage, cache hit rate, reasoning, context, and rate limits.
	dur := 134.0
	completeJob := control.Job{
		ID:              "0123456789abcdef01234567",
		Project:         "basecamp",
		Status:          control.Succeeded,
		Standing:        true,
		Created:         time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
		Started:         time.Date(2026, 12, 9, 10, 0, 1, 0, time.UTC),
		Ended:           time.Date(2026, 12, 9, 10, 2, 15, 0, time.UTC),
		DurationSeconds: &dur,
		Inference: &execution.InferenceUsage{
			Model:                     "gpt-6.2-sol",
			ReasoningEffort:           "medium",
			RequestsDispatched:        4,
			ResponsesCompleted:        3,
			ResponsesFailed:           0,
			ResponsesInterrupted:      1,
			Retries:                   1,
			UsageStatus:               execution.UsageComplete,
			InputTokens:               i64(100000),
			CachedInputTokens:         i64(80000),
			UncachedInputTokens:       i64(20000),
			OutputTokens:              i64(4500),
			ReasoningTokens:           i64(1200),
			TotalTokens:               i64(104500),
			InputCacheHitRate:         f64(0.80),
			ContextWindowTokens:       i64(272000),
			CurrentContextTokens:      i64(42000),
			PeakContextTokens:         i64(68000),
			CurrentContextUtilization: f64(42000.0 / 272000.0),
			PeakContextUtilization:    f64(68000.0 / 272000.0),
			ContextCompactions:        1,
			RateLimits: &execution.ProviderRateLimits{
				Primary: &execution.RateLimitWindow{UsedPercent: f64(45.0), WindowMinutes: i64(300)},
			},
		},
	}
	var out bytes.Buffer
	if err := formatJobInspectText(&out, completeJob, op); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"duration:   2m14s",
		"model:      gpt-6.2-sol (effort: medium)",
		"inference:  4 dispatched, 3 completed, 0 failed, 1 interrupted, 1 retries",
		"total 104500",
		"in 100000 (80000 cached / 20000 uncached, 80.0% hit)",
		"out 4500 (reasoning 1200)",
		"[complete]",
		"current 42000/272000 (15.4%), peak 68000/272000 (25.0%), 1 compaction(s)",
		"primary: 45.0% used (300m)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("job inspect text missing %q:\n%s", want, text)
		}
	}

	// 2. job inspect with unavailable usage & quota exhaustion must NOT show 0 tokens.
	exhaustedJob := control.Job{
		ID:       "abcdef0123456789abcdef01",
		Project:  "basecamp",
		Status:   control.Failed,
		Standing: true,
		Created:  time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC),
		Failure:  &execution.Event{Stage: execution.Provider, Outcome: execution.Failed, Reason: execution.ProviderUsageExhausted, HTTPStatus: 200},
		Inference: &execution.InferenceUsage{
			Model:              "gpt-6.2-sol",
			RequestsDispatched: 1,
			ResponsesFailed:    1,
			UsageStatus:        execution.UsageUnavailable,
			QuotaErrorCode:     "subscription_sharing_usage_limit_exceeded",
		},
	}
	out.Reset()
	if err := formatJobInspectText(&out, exhaustedJob, op); err != nil {
		t.Fatal(err)
	}
	text = out.String()
	for _, want := range []string{
		"tokens:     unavailable",
		"quota:      exhausted (subscription_sharing_usage_limit_exceeded)",
		"check ChatGPT Settings -> Usage",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("exhausted job inspect text missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "total 0") {
		t.Fatalf("unavailable usage was misrepresented as zero:\n%s", text)
	}

	// 3. project inspect renders retained aggregate usage with partial status honestly.
	pv := control.ProjectView{
		Project: control.Project{ID: "basecamp"},
		Profile: &control.Profile{Mode: "standing", Repository: "grounded042/basecamp", Model: "gpt-6.2-sol", Allowed: true, AttemptLimit: 5, AttemptsRemaining: 3, AttemptsUsed: 2},
		Usage: &control.ProjectUsage{
			JobsTotal:               2,
			JobsWithInference:       2,
			JobsWithTokenUsage:      1,
			JobsWithIncompleteUsage: 1,
			UsageStatus:             execution.UsagePartial,
			RequestsDispatched:      6,
			ResponsesCompleted:      5,
			ResponsesFailed:         1,
			InputTokens:             i64(100000),
			CachedInputTokens:       i64(80000),
			UncachedInputTokens:     i64(20000),
			OutputTokens:            i64(4500),
			TotalTokens:             i64(104500),
			InputCacheHitRate:       f64(0.80),
			PeakContextTokens:       i64(68000),
			TotalDurationSeconds:    200,
		},
	}
	out.Reset()
	if err := formatProjectInspectText(&out, pv, time.Now().UTC(), op); err != nil {
		t.Fatal(err)
	}
	text = out.String()
	for _, want := range []string{
		"usage:          2 job(s) (2 with inference, duration 3m20s)",
		"requests:     6 dispatched, 5 completed, 1 failed, 0 interrupted, 0 retries",
		"partial: 1/2 jobs with token usage",
		"peak context: 68000 tokens",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("project inspect text missing %q:\n%s", want, text)
		}
	}
}
