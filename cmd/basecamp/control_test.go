package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/siwc"
)

func TestControlStandingGrantAndLedger(t *testing.T) {
	root := t.TempDir()
	grants, standing := filepath.Join(root, "profiles"), filepath.Join(root, "standing")
	for _, dir := range []string{grants, standing} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	policy := standingPolicy{
		Repository: "owner/repo", RepositoryID: 7, TargetBranch: "release/v1",
		ExpiresAt: time.Now().Add(time.Hour), MaxAttempts: 1, IncludedUsageOnly: true,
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
		Repository: "owner/repo", RepositoryID: 7, TargetBranch: "main",
		ExpiresAt: time.Now().Add(time.Hour), MaxAttempts: 2, IncludedUsageOnly: true,
		MaxInferenceRequests: &maxReq, MaxTaskSeconds: &maxSec,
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
	if err != nil || !lp.Allowed || lp.MaxInferenceRequests == nil || *lp.MaxInferenceRequests != 12 ||
		lp.MaxTaskSeconds == nil || *lp.MaxTaskSeconds != 900 {
		t.Fatalf("expected explicit owner limits on profile, got %+v err=%v", lp, err)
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
	defaultPolicy := standingPolicy{Repository: "owner/repo", RepositoryID: 7, ExpiresAt: time.Now().Add(time.Hour), MaxAttempts: 1, IncludedUsageOnly: true}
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
	if err != nil || dp.TargetBranch != "" || dp.Model != "" || dp.Allowed {
		t.Fatalf("standing profile without explicit target_branch/model must not assume main or allow standing: profile=%+v err=%v", dp, err)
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
	method, path, body, watch, err := controlRoute("status", nil)
	if err != nil || method != "GET" || path != "/status" || body != nil || watch {
		t.Fatalf("unexpected status route: %s %s %v %v %v", method, path, body, watch, err)
	}
	if _, _, _, _, err := controlRoute("status", []string{"extra"}); err == nil {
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
	var buf bytes.Buffer
	if err := formatStatusText(&buf, st, []control.ProjectView{pv}, now); err != nil {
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
	if err := formatProjectInspectText(&buf, pv, now); err != nil {
		t.Fatal(err)
	}
	inspectOut := buf.String()
	for _, want := range []string{"/tmp/standing/policy.json", "docs/control.md", "2/2 used (0 remaining)", "expired"} {
		if !strings.Contains(inspectOut, want) {
			t.Fatalf("project inspect output missing %q:\n%s", want, inspectOut)
		}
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
	formatted := describeControlError(stateDir, "-state", err)
	if formatted == nil || !strings.Contains(formatted.Error(), control.ReasonStandingAuthorizationExpired) ||
		!strings.Contains(formatted.Error(), control.ReasonStandingAllowanceExhausted) ||
		!strings.Contains(formatted.Error(), "basecamp standing renew demo") {
		t.Fatalf("unexpected formatted rejection error: %v", formatted)
	}
}
