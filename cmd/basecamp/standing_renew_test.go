package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/publish"
	"github.com/grounded042/basecamp/internal/siwc"
)

type standingFixtureEnv struct {
	stateDir    string
	profilesDir string
	standingDir string
	policyPath  string
	profilePath string
}

func newStandingFixture(t *testing.T, project string, policy standingPolicy, usedAttempts int) standingFixtureEnv {
	t.Helper()
	stateDir, err := os.MkdirTemp("/tmp", "bc-renew-")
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
	for i := range usedAttempts {
		if err := reserveAttempt(standingPathDir, fmt.Sprintf("attempt%02d", i+1), max(usedAttempts, policy.MaxAttempts)); err != nil {
			t.Fatal(err)
		}
	}
	policyBytes, err := marshalPrettyJSON(policy)
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(standingPathDir, "policy.json")
	if err := os.WriteFile(policyPath, policyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	grantBytes, err := marshalPrettyJSON(projectGrant{
		Mode:   "standing",
		Policy: policyPath,
		SHA256: fmt.Sprintf("%x", sha256.Sum256(policyBytes)),
	})
	if err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(profilesDir, project+".json")
	if err := os.WriteFile(profilePath, grantBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return standingFixtureEnv{
		stateDir:    stateDir,
		profilesDir: profilesDir,
		standingDir: standingPathDir,
		policyPath:  policyPath,
		profilePath: profilePath,
	}
}

func startStandingTestDaemon(t *testing.T, env standingFixtureEnv) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- control.Serve(ctx, env.stateDir, projectRunner{
			dir:           env.profilesDir,
			allowStanding: true,
		})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := control.Request(t.Context(), env.stateDir, "GET", "/status", nil); err == nil {
			stopped := false
			return func() {
				if stopped {
					return
				}
				stopped = true
				cancel()
				<-done
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	t.Fatal("standing test daemon did not become ready")
	return nil
}

func sampleStandingPolicy(expires time.Time, maxAttempts int) standingPolicy {
	return standingPolicy{
		ExpiresAt:         expires,
		MaxAttempts:       maxAttempts,
		IncludedUsageOnly: true,
		Tart:              "/usr/bin/false",
		Image:             "/tmp/worker.raw",
		ImageSHA256:       strings.Repeat("a", 64),
		Codex:             "/usr/bin/false",
		Source:            "/tmp/mirror.git",
		Repository:        "owner/repo",
		RepositoryID:      77,
		TargetBranch:      "main",
		AppID:             10,
		InstallationID:    20,
		AppKeyDir:         "/tmp/secrets/github-app",
		Publisher:         "/tmp/basecamp",
		PublisherSHA256:   strings.Repeat("b", 64),
		AllowedPaths:      []string{"docs/control.md", "docs/roadmap.md"},
		Subscription: siwc.Config{
			Registration: "/tmp/standing/siwc-registration.json",
			StoreDir:     "/tmp/secrets/siwc",
			Model:        siwc.DefaultModel,
		},
	}
}

func TestStandingInspectAndRenewWithDaemon(t *testing.T) {
	// This fixture also talks to the real control daemon, whose readiness
	// check compares the renewed expiry against the wall clock.
	now := time.Now().UTC().Truncate(time.Second)
	orig := sampleStandingPolicy(now.Add(-3*time.Hour), 2)
	env := newStandingFixture(t, "demo", orig, 2)

	// Read-only inspect detects both expired and exhausted without modifying disk.
	inspected, err := inspectStandingProject(env.stateDir, "demo", now)
	if err != nil {
		t.Fatal(err)
	}
	if !inspected.DigestMatch || !inspected.Expired || !inspected.Exhausted ||
		inspected.AttemptsUsed != 2 || inspected.AttemptLimit != 2 || inspected.AttemptsRemaining != 0 ||
		!slices.Contains(inspected.BlockedReasons, control.ReasonStandingAuthorizationExpired) ||
		!slices.Contains(inspected.BlockedReasons, control.ReasonStandingAllowanceExhausted) {
		t.Fatalf("unexpected standing inspect result: %+v", inspected)
	}
	var textBuf bytes.Buffer
	if err := formatStandingInspectText(&textBuf, inspected, now); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(textBuf.String(), "2/2 used (0 remaining") || !strings.Contains(textBuf.String(), "expired") {
		t.Fatalf("unexpected inspect text:\n%s", textBuf.String())
	}

	stop := startStandingTestDaemon(t, env)
	defer stop()
	if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
		t.Fatal(err)
	}

	// Submission is denied before renewal.
	if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/jobs", map[string]string{"task": "Update docs"}); err == nil {
		t.Fatal("expected submission to be denied on expired+exhausted grant")
	}

	origPolicyBytes, err := os.ReadFile(env.policyPath)
	if err != nil {
		t.Fatal(err)
	}
	origProfileBytes, err := os.ReadFile(env.profilePath)
	if err != nil {
		t.Fatal(err)
	}

	// Dry-run computes the plan and leaves all files completely unchanged.
	dryRes, err := executeStandingRenew(t.Context(), standingRenewOptions{
		stateDir:    env.stateDir,
		project:     "demo",
		extend:      24 * time.Hour,
		addAttempts: 3,
		dryRun:      true,
	}, standingRenewDeps{
		now: func() time.Time { return now },
		confirm: func(_, _ string) (bool, error) {
			t.Fatal("dry-run must not invoke interactive confirmation")
			return false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !dryRes.DryRun || dryRes.AttemptsUsed != 2 || dryRes.PreviousAttemptLimit != 2 ||
		dryRes.NewAttemptLimit != 5 || dryRes.NewRemaining != 3 ||
		!dryRes.NewExpiresAt.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPolicyBytes) {
		t.Fatal("dry-run modified policy.json")
	}
	if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProfileBytes) {
		t.Fatal("dry-run modified profile")
	}

	// Real renewal requires explicit approval and preserves scope & cumulative ledger.
	var sawSummary, sawExpected string
	res, err := executeStandingRenew(t.Context(), standingRenewOptions{
		stateDir:    env.stateDir,
		project:     "demo",
		extend:      24 * time.Hour,
		addAttempts: 2,
	}, standingRenewDeps{
		now: func() time.Time { return now },
		confirm: func(summary, expected string) (bool, error) {
			sawSummary, sawExpected = summary, expected
			return true, nil
		},
	})
	if err != nil {
		t.Fatalf("standing renew failed: %v", err)
	}
	if sawExpected != "renew demo" || !strings.Contains(sawSummary, "attempts used: 2") ||
		!strings.Contains(sawSummary, "never reset or refunded") || !strings.Contains(sawSummary, "docs/control.md") {
		t.Fatalf("unexpected approval prompt: expected=%q\n%s", sawExpected, sawSummary)
	}
	if res.DryRun || res.AttemptsUsed != 2 || res.NewAttemptLimit != 4 || res.NewRemaining != 2 ||
		!res.DaemonRegistered || !res.ProjectPaused {
		t.Fatalf("expected renewed registered project to remain paused pending explicit owner resume: %+v", res)
	}

	// Verify explicit owner resume command is printed in human-readable output.
	var renewText bytes.Buffer
	ctlOp := operatorCommands{routineCmd: "basecamp-ctl", adminCmd: "basecamp"}
	if err := formatStandingRenewText(&renewText, res, ctlOp); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(renewText.String(), "project left paused") ||
		!strings.Contains(renewText.String(), "basecamp-ctl project resume demo") {
		t.Fatalf("expected explicit owner resume command in output:\n%s", renewText.String())
	}

	// Verify cumulative attempt ledger files are intact.
	if count, err := countAttempts(env.standingDir); err != nil || count != 2 {
		t.Fatalf("cumulative attempt ledger was modified: count=%d err=%v", count, err)
	}

	// Verify file modes remain 0600 and scope fields were preserved verbatim.
	for _, p := range []string{env.policyPath, env.profilePath} {
		info, err := os.Lstat(p)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("file %s lost mode 0600: %v %v", p, info, err)
		}
	}
	reloaded, _, err := readStrictStandingPolicy(env.policyPath, env.standingDir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Repository != orig.Repository || reloaded.RepositoryID != orig.RepositoryID ||
		reloaded.TargetBranch != orig.TargetBranch || reloaded.ImageSHA256 != orig.ImageSHA256 ||
		reloaded.PublisherSHA256 != orig.PublisherSHA256 || reloaded.AppKeyDir != orig.AppKeyDir ||
		reloaded.Subscription.StoreDir != orig.Subscription.StoreDir ||
		reloaded.Subscription.Model != orig.Subscription.Model ||
		!slices.Equal(reloaded.AllowedPaths, orig.AllowedPaths) ||
		!reloaded.IncludedUsageOnly || reloaded.MaxAttempts != 4 {
		t.Fatalf("standing renewal altered policy scope: got=%+v orig=%+v", reloaded, orig)
	}

	// Daemon observes renewed authorization while keeping project paused until explicit resume.
	raw, err := control.Request(t.Context(), env.stateDir, "GET", "/projects/demo", nil)
	if err != nil {
		t.Fatal(err)
	}
	var pv control.ProjectView
	if err := json.Unmarshal(raw, &pv); err != nil {
		t.Fatal(err)
	}
	if !pv.Paused || pv.Profile == nil || !pv.Profile.Allowed ||
		pv.Profile.AttemptsUsed != 2 || pv.Profile.AttemptLimit != 4 || pv.Profile.AttemptsRemaining != 2 {
		t.Fatalf("expected renewed project to stay paused with valid renewed profile: %+v", pv)
	}

	// Explicit owner resume makes the renewed project ready.
	resumedRaw, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/resume", nil)
	if err != nil {
		t.Fatal(err)
	}
	var resumedPV control.ProjectView
	if err := json.Unmarshal(resumedRaw, &resumedPV); err != nil {
		t.Fatal(err)
	}
	if resumedPV.Paused || resumedPV.Profile == nil || !resumedPV.Profile.Allowed || len(resumedPV.BlockedReasons) != 0 {
		t.Fatalf("expected explicitly resumed project to be ready, got %+v", resumedPV)
	}
}

func TestStandingRenewPreservesPausedProject(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	env := newStandingFixture(t, "paused-proj", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
	stop := startStandingTestDaemon(t, env)
	defer stop()
	if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "paused-proj"}); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/paused-proj/pause", nil); err != nil {
		t.Fatal(err)
	}
	res, err := executeStandingRenew(t.Context(), standingRenewOptions{
		stateDir:    env.stateDir,
		project:     "paused-proj",
		extend:      12 * time.Hour,
		addAttempts: 1,
	}, standingRenewDeps{
		now:     func() time.Time { return now },
		confirm: func(_, _ string) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.ProjectPaused {
		t.Fatal("renewal unexpectedly unpaused a previously paused project")
	}
	raw, err := control.Request(t.Context(), env.stateDir, "GET", "/projects/paused-proj", nil)
	if err != nil {
		t.Fatal(err)
	}
	var pv control.ProjectView
	if err := json.Unmarshal(raw, &pv); err != nil {
		t.Fatal(err)
	}
	if !pv.Paused || pv.Profile == nil || !pv.Profile.Allowed {
		t.Fatalf("expected renewed project to stay paused with valid renewed profile, got %+v", pv)
	}
}

func TestStandingRenewAdversarialAndCrashSafety(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("declined approval leaves files untouched", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return false, nil },
		})
		if err == nil || !strings.Contains(err.Error(), "canceled") {
			t.Fatalf("expected cancellation error, got %v", err)
		}
		if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPol) {
			t.Fatal("declined renewal modified policy")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("declined renewal modified profile")
		}
	})

	t.Run("refuses unpinned policy modification instead of adopting it", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		origPol, _ := os.ReadFile(env.policyPath)
		if err := os.WriteFile(env.policyPath, append(origPol, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
		})
		if err == nil || !strings.Contains(err.Error(), "SHA-256") {
			t.Fatalf("expected SHA-256 mismatch refusal, got %v", err)
		}
	})

	t.Run("refuses symlink policy or unsafe mode", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		if err := os.Chmod(env.policyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: time.Hour, addAttempts: 1, dryRun: true,
		}, standingRenewDeps{now: func() time.Time { return now }}); err == nil {
			t.Fatal("accepted 0644 policy file")
		}
		target := filepath.Join(t.TempDir(), "outside.json")
		_ = os.WriteFile(target, []byte(`{}`), 0o600)
		_ = os.Remove(env.policyPath)
		if err := os.Symlink(target, env.policyPath); err != nil {
			t.Fatal(err)
		}
		if _, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: time.Hour, addAttempts: 1, dryRun: true,
		}, standingRenewDeps{now: func() time.Time { return now }}); err == nil {
			t.Fatal("accepted symlink policy file")
		}
	})

	t.Run("refuses renewing still-expired or still-exhausted or >100 attempts", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 2), 2)
		if _, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", addAttempts: 1, dryRun: true,
		}, standingRenewDeps{now: func() time.Time { return now }}); err == nil || !strings.Contains(err.Error(), "not in the future") {
			t.Fatalf("expected expired refusal when -extend omitted, got %v", err)
		}
		if _, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: time.Hour, dryRun: true,
		}, standingRenewDeps{now: func() time.Time { return now }}); err == nil || !strings.Contains(err.Error(), "0 attempts remaining") {
			t.Fatalf("expected exhausted refusal when -add-attempts omitted, got %v", err)
		}
		if _, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: time.Hour, addAttempts: 99, dryRun: true,
		}, standingRenewDeps{now: func() time.Time { return now }}); err == nil || !strings.Contains(err.Error(), "between 1 and 100") {
			t.Fatalf("expected >100 refusal, got %v", err)
		}
	})

	t.Run("interrupted update before profile write rolls back policy cleanly", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
			writeHooks: &atomicWriteHooks{
				beforeRename: func(dest string, _ int) error {
					if dest == env.profilePath {
						return errors.New("simulated pre-rename failure")
					}
					return nil
				},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "rolled back") {
			t.Fatalf("expected rollback error on pre-rename profile failure, got %v", err)
		}
		if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPol) {
			t.Fatal("policy.json was not rolled back to original bytes")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("profile unexpectedly changed on pre-rename failure")
		}
	})

	t.Run("refuses renewal while active job exists on daemon", func(t *testing.T) {
		env := newStandingFixture(t, "active-proj", sampleStandingPolicy(now.Add(time.Hour), 2), 0)
		// Seed a queued job in state.json before starting daemon (paused so it stays queued).
		stop := startStandingTestDaemon(t, env)
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "active-proj"}); err != nil {
			t.Fatal(err)
		}
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/active-proj/pause", nil); err != nil {
			t.Fatal(err)
		}
		stop()

		// Inject a queued job into state.json while paused, then restart daemon.
		statePath := filepath.Join(env.stateDir, "state.json")
		rawState, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		var snap map[string]any
		if err := json.Unmarshal(rawState, &snap); err != nil {
			t.Fatal(err)
		}
		snap["jobs"] = map[string]any{
			"aaaaaaaaaaaaaaaaaaaaaaaa": map[string]any{
				"id":         "aaaaaaaaaaaaaaaaaaaaaaaa",
				"project":    "active-proj",
				"status":     "queued",
				"created_at": now.Format(time.RFC3339),
				"budget":     map[string]any{},
			},
		}
		updatedState, err := json.Marshal(snap)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, updatedState, 0o600); err != nil {
			t.Fatal(err)
		}

		stop = startStandingTestDaemon(t, env)
		defer stop()
		_, err = executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "active-proj", extend: 2 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
		})
		if err == nil || !strings.Contains(err.Error(), "active or queued job") {
			t.Fatalf("expected active job refusal, got %v", err)
		}
	})

	t.Run("non-interactive terminal fails closed without modifying files", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		// Only run this check when /dev/tty is unavailable or use a child process without controlling TTY.
		if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
			_ = tty.Close()
			t.Skip("controlling /dev/tty is attached in this test process")
		}
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: time.Hour, addAttempts: 1,
		}, standingRenewDeps{now: func() time.Time { return now }})
		if err == nil || !strings.Contains(err.Error(), "interactive owner terminal") {
			t.Fatalf("expected interactive terminal requirement error, got %v", err)
		}
		if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPol) {
			t.Fatal("non-interactive failure modified policy")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("non-interactive failure modified profile")
		}
	})

	t.Run("human-readable output never leaks credential canaries", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 2), 1)
		secretsDir := filepath.Join(env.stateDir, "secrets")
		for _, sub := range []string{"siwc", "github-app"} {
			if err := os.MkdirAll(filepath.Join(secretsDir, sub), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		canary := "TOP_SECRET_CREDENTIAL_CANARY_987654"
		if err := os.WriteFile(filepath.Join(secretsDir, "siwc", "session.json"), []byte(canary), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(secretsDir, "github-app", "app-key.pem"), []byte(canary), 0o600); err != nil {
			t.Fatal(err)
		}
		inspected, err := inspectStandingProject(env.stateDir, "demo", now)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := formatStandingInspectText(&buf, inspected, now); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), canary) {
			t.Fatalf("standing inspect leaked credential canary:\n%s", buf.String())
		}
		dryRes, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 2 * time.Hour, addAttempts: 1, dryRun: true,
		}, standingRenewDeps{now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		buf.Reset()
		if err := formatStandingRenewText(&buf, dryRes, operatorCommands{routineCmd: "basecamp", adminCmd: "basecamp"}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), canary) {
			t.Fatalf("standing renew leaked credential canary:\n%s", buf.String())
		}
	})
}

func TestStandingRenewConcurrentMutationsDuringConfirmation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	assertUnchanged := func(t *testing.T, env standingFixtureEnv, origPol, origProf []byte) {
		t.Helper()
		if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPol) {
			t.Fatal("policy.json was modified despite concurrent state change")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("profile was modified despite concurrent state change")
		}
	}

	t.Run("independent pause during confirmation fails closed and does not resume", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		stop := startStandingTestDaemon(t, env)
		defer stop()
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
			t.Fatal(err)
		}
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/resume", nil); err != nil {
			t.Fatal(err)
		}
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)

		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now: func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) {
				// Another operator pauses the project while confirmation is open.
				if _, pErr := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/pause", nil); pErr != nil {
					return false, pErr
				}
				return true, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "paused independently") {
			t.Fatalf("expected independent pause refusal, got %v", err)
		}
		assertUnchanged(t, env, origPol, origProf)
		raw, err := control.Request(t.Context(), env.stateDir, "GET", "/projects/demo", nil)
		if err != nil {
			t.Fatal(err)
		}
		var pv control.ProjectView
		_ = json.Unmarshal(raw, &pv)
		if !pv.Paused {
			t.Fatal("project paused independently during confirmation was resumed")
		}
	})

	t.Run("independent resume of paused project during confirmation fails closed", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		stop := startStandingTestDaemon(t, env)
		defer stop()
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
			t.Fatal(err)
		}
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/pause", nil); err != nil {
			t.Fatal(err)
		}
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now: func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) {
				if _, rErr := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/resume", nil); rErr != nil {
					return false, rErr
				}
				return true, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "resumed independently") {
			t.Fatalf("expected independent resume refusal, got %v", err)
		}
		assertUnchanged(t, env, origPol, origProf)
	})

	t.Run("project registration appearing during confirmation fails closed", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		stop := startStandingTestDaemon(t, env)
		defer stop()
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now: func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) {
				if _, regErr := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); regErr != nil {
					return false, regErr
				}
				return true, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "registration state") {
			t.Fatalf("expected registration state change refusal, got %v", err)
		}
		assertUnchanged(t, env, origPol, origProf)
	})

	t.Run("concurrent job submission during confirmation fails closed", func(t *testing.T) {
		// Start with an active, valid grant so a concurrent submission succeeds during confirmation.
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(time.Hour), 2), 0)
		// Pause after submission by submitting to a separate mock? Instead register a standing project
		// whose policy has an absent image (starts Checking/Running briefly, or pause right after).
		// Use a custom control daemon with fixture-like runner that keeps the job Queued while paused,
		// OR submit directly on the live standing daemon and immediately verify active job detection.
		ctx, cancel := context.WithCancel(t.Context())
		blockRun := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- control.Serve(ctx, env.stateDir, blockingControlRunner{
				inner: projectRunner{dir: env.profilesDir, allowStanding: true},
				block: blockRun,
			})
		}()
		t.Cleanup(func() {
			close(blockRun)
			cancel()
			<-done
		})
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := control.Request(t.Context(), env.stateDir, "GET", "/status", nil); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
			t.Fatal(err)
		}
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/resume", nil); err != nil {
			t.Fatal(err)
		}
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)

		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now: func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) {
				if _, sErr := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/jobs", map[string]string{"task": "concurrent task"}); sErr != nil {
					return false, sErr
				}
				return true, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "active or queued job") {
			t.Fatalf("expected active job refusal after concurrent submit, got %v", err)
		}
		assertUnchanged(t, env, origPol, origProf)
	})

	t.Run("policy edit during confirmation fails closed", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		mutated := append(slices.Clone(origPol), '\n')
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now: func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) {
				if wErr := os.WriteFile(env.policyPath, mutated, 0o600); wErr != nil {
					return false, wErr
				}
				return true, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "standing policy changed during confirmation") {
			t.Fatalf("expected policy drift refusal, got %v", err)
		}
		if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, mutated) {
			t.Fatal("renew overwrote concurrently modified policy")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("renew modified profile after policy drift")
		}
	})

	t.Run("profile edit during confirmation fails closed", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		mutated := append(slices.Clone(origProf), '\n')
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now: func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) {
				if wErr := os.WriteFile(env.profilePath, mutated, 0o600); wErr != nil {
					return false, wErr
				}
				return true, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "project profile changed during confirmation") {
			t.Fatalf("expected profile drift refusal, got %v", err)
		}
		if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPol) {
			t.Fatal("renew modified policy after profile drift")
		}
	})

	t.Run("attempt ledger change during confirmation fails closed", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 2), 1)
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now: func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) {
				if rErr := reserveAttempt(env.standingDir, "concurrent-attempt", 5); rErr != nil {
					return false, rErr
				}
				return true, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "attempt ledger changed during confirmation") {
			t.Fatalf("expected ledger change refusal, got %v", err)
		}
		assertUnchanged(t, env, origPol, origProf)
	})

	t.Run("clock passing approved expiry during confirmation fails closed", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		current := now
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 5 * time.Minute, addAttempts: 1,
		}, standingRenewDeps{
			now: func() time.Time { return current },
			confirm: func(_, _ string) (bool, error) {
				current = now.Add(10 * time.Minute)
				return true, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "no longer in the future") {
			t.Fatalf("expected post-confirmation expiry refusal, got %v", err)
		}
		assertUnchanged(t, env, origPol, origProf)
	})

	t.Run("independent pause after renewal pause leaves project paused", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		stop := startStandingTestDaemon(t, env)
		defer stop()
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
			t.Fatal(err)
		}
		res, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
			afterPause: func() error {
				// Another operator issues pause after renewal's own pause.
				_, pErr := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/pause", nil)
				return pErr
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.ProjectPaused {
			t.Fatal("renewal must leave project paused and never override an independent pause")
		}
		raw, err := control.Request(t.Context(), env.stateDir, "GET", "/projects/demo", nil)
		if err != nil {
			t.Fatal(err)
		}
		var pv control.ProjectView
		_ = json.Unmarshal(raw, &pv)
		if !pv.Paused {
			t.Fatal("project was auto-resumed despite independent pause")
		}
	})

	t.Run("independent resume immediately before file replacement aborts without modifying files (active project)", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		stop := startStandingTestDaemon(t, env)
		defer stop()
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
			t.Fatal(err)
		}
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
			afterPause: func() error {
				_, rErr := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/resume", nil)
				return rErr
			},
		})
		if err == nil || !strings.Contains(err.Error(), "resumed concurrently before authorization files were written") {
			t.Fatalf("expected pre-write concurrent resume abort, got %v", err)
		}
		assertUnchanged(t, env, origPol, origProf)
	})

	t.Run("independent resume immediately before file replacement aborts without modifying files (already-paused project)", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		stop := startStandingTestDaemon(t, env)
		defer stop()
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
			t.Fatal(err)
		}
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/pause", nil); err != nil {
			t.Fatal(err)
		}
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
			afterPause: func() error {
				_, rErr := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/resume", nil)
				return rErr
			},
		})
		if err == nil || !strings.Contains(err.Error(), "resumed concurrently before authorization files were written") {
			t.Fatalf("expected pre-write concurrent resume abort on already-paused project, got %v", err)
		}
		assertUnchanged(t, env, origPol, origProf)
	})

	t.Run("concurrent resume after file replacement fails daemon re-registration safely", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		stop := startStandingTestDaemon(t, env)
		defer stop()
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
			t.Fatal(err)
		}
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
			beforeRegister: func() error {
				_, rErr := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/resume", nil)
				return rErr
			},
		})
		if err == nil || !strings.Contains(err.Error(), "daemon re-registration failed") {
			t.Fatalf("expected daemon re-registration failure after concurrent resume, got %v", err)
		}
		// Daemon must fail closed on profile_modified until re-registered.
		_, submitErr := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/jobs", map[string]string{"task": "should fail"})
		var apiErr *control.APIError
		if !errors.As(submitErr, &apiErr) || !slices.Contains(apiErr.Reasons, control.ReasonProfileModified) {
			t.Fatalf("expected daemon to fail closed with profile_modified, got %v", submitErr)
		}
	})
}

type blockingControlRunner struct {
	inner projectRunner
	block chan struct{}
}

func (r blockingControlRunner) Profile(id, pin string) (control.Profile, error) {
	return r.inner.Profile(id, pin)
}

func (r blockingControlRunner) Run(ctx context.Context, _ control.Project, _ control.Job, _ func(string) error) (*control.Review, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.block:
		return &control.Review{Kind: "mock"}, nil
	}
}

func TestStandingRenewAtomicWriteFailureInjection(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	setupRegistered := func(t *testing.T) (standingFixtureEnv, []byte, []byte, string, func()) {
		t.Helper()
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(-time.Hour), 1), 1)
		origPol, err := os.ReadFile(env.policyPath)
		if err != nil {
			t.Fatal(err)
		}
		origProf, err := os.ReadFile(env.profilePath)
		if err != nil {
			t.Fatal(err)
		}
		origProfPin := fmt.Sprintf("%x", sha256.Sum256(origProf))
		stop := startStandingTestDaemon(t, env)
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
			stop()
			t.Fatal(err)
		}
		return env, origPol, origProf, origProfPin, stop
	}

	getProjectView := func(t *testing.T, stateDir string) control.ProjectView {
		t.Helper()
		raw, err := control.Request(t.Context(), stateDir, "GET", "/projects/demo", nil)
		if err != nil {
			t.Fatal(err)
		}
		var pv control.ProjectView
		if err := json.Unmarshal(raw, &pv); err != nil {
			t.Fatal(err)
		}
		return pv
	}

	t.Run("policy pre-rename failure leaves policy, profile, and pin unchanged", func(t *testing.T) {
		env, origPol, origProf, origPin, stop := setupRegistered(t)
		defer stop()
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
			writeHooks: &atomicWriteHooks{
				beforeRename: func(dest string, _ int) error {
					if dest == env.policyPath {
						return errors.New("injected policy pre-rename error")
					}
					return nil
				},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "destination was not replaced") {
			t.Fatalf("unexpected policy pre-rename error: %v", err)
		}
		if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPol) {
			t.Fatal("policy.json changed despite pre-rename failure")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("profile changed despite policy pre-rename failure")
		}
		pv := getProjectView(t, env.stateDir)
		if pv.Pin != origPin || !pv.Paused {
			t.Fatalf("expected original pin and paused state, got %+v", pv)
		}
	})

	t.Run("policy post-rename dir-sync failure reports replacement accurately and keeps daemon fail-closed", func(t *testing.T) {
		env, origPol, origProf, origPin, stop := setupRegistered(t)
		defer stop()
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
			writeHooks: &atomicWriteHooks{
				afterRename: func(dest string, _ int) error {
					if dest == env.policyPath {
						return errors.New("injected policy dir sync error")
					}
					return nil
				},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "was replaced on disk, but parent directory sync failed") ||
			strings.Contains(err.Error(), "original policy unchanged") {
			t.Fatalf("expected accurate post-rename durability error, got: %v", err)
		}
		// Policy WAS replaced on disk; profile was NOT updated; daemon fails closed on standing_policy_modified.
		if got, _ := os.ReadFile(env.policyPath); bytes.Equal(got, origPol) {
			t.Fatal("expected policy.json to contain replaced bytes after post-rename failure")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("profile must not be updated after policy post-rename sync failure")
		}
		pv := getProjectView(t, env.stateDir)
		if pv.Pin != origPin || !pv.Paused || !slices.Contains(pv.BlockedReasons, control.ReasonStandingPolicyModified) {
			t.Fatalf("expected daemon fail-closed on standing_policy_modified with original pin, got %+v", pv)
		}
	})

	t.Run("profile pre-rename failure with failed policy rollback reports mismatch accurately", func(t *testing.T) {
		env, origPol, origProf, origPin, stop := setupRegistered(t)
		defer stop()
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
			writeHooks: &atomicWriteHooks{
				beforeRename: func(dest string, attempt int) error {
					if dest == env.profilePath {
						return errors.New("injected profile pre-rename error")
					}
					if dest == env.policyPath && attempt == 2 {
						return errors.New("injected rollback pre-rename error")
					}
					return nil
				},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "standing policy rollback failed before replacement") ||
			!strings.Contains(err.Error(), "standing_policy_modified") {
			t.Fatalf("expected accurate failed-rollback error, got: %v", err)
		}
		if got, _ := os.ReadFile(env.policyPath); bytes.Equal(got, origPol) {
			t.Fatal("expected updated policy bytes to remain after failed rollback")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("profile should still hold original bytes after pre-rename failure")
		}
		pv := getProjectView(t, env.stateDir)
		if pv.Pin != origPin || !slices.Contains(pv.BlockedReasons, control.ReasonStandingPolicyModified) {
			t.Fatalf("expected daemon fail-closed on standing_policy_modified, got %+v", pv)
		}
	})

	t.Run("profile post-rename dir-sync failure does not roll back policy and keeps daemon fail-closed on profile_modified", func(t *testing.T) {
		env, origPol, origProf, origPin, stop := setupRegistered(t)
		defer stop()
		_, err := executeStandingRenew(t.Context(), standingRenewOptions{
			stateDir: env.stateDir, project: "demo", extend: 24 * time.Hour, addAttempts: 1,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
			writeHooks: &atomicWriteHooks{
				afterRename: func(dest string, _ int) error {
					if dest == env.profilePath {
						return errors.New("injected profile dir sync error")
					}
					return nil
				},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "was replaced on disk after policy update, but parent directory sync failed") ||
			strings.Contains(err.Error(), "rolled back") {
			t.Fatalf("expected accurate profile post-rename durability error without rollback claim, got: %v", err)
		}
		// Both policy.json and profile were replaced and their SHA-256 matches, while daemon still pins origPin.
		gotPol, _ := os.ReadFile(env.policyPath)
		gotProf, _ := os.ReadFile(env.profilePath)
		if bytes.Equal(gotPol, origPol) || bytes.Equal(gotProf, origProf) {
			t.Fatal("expected both policy and profile to reflect replaced bytes after post-rename profile dir-sync error")
		}
		inspected, iErr := inspectStandingProject(env.stateDir, "demo", now)
		if iErr != nil || !inspected.DigestMatch {
			t.Fatalf("expected policy and profile digests to remain matched after post-rename profile sync error: %+v err=%v", inspected, iErr)
		}
		pv := getProjectView(t, env.stateDir)
		if pv.Pin != origPin || !pv.Paused || !slices.Contains(pv.BlockedReasons, control.ReasonProfileModified) {
			t.Fatalf("expected daemon fail-closed on profile_modified with original pin, got %+v", pv)
		}
	})
}

func TestStandingScopeTransitionAndRenewalPreservation(t *testing.T) {
	// The daemon derives readiness from the real clock.
	now := time.Now().UTC().Truncate(time.Second)
	// Start with a legacy policy (Scope omitted, explicit AllowedPaths) that is expired/exhausted.
	orig := sampleStandingPolicy(now.Add(-2*time.Hour), 2)
	if orig.Scope != "" {
		t.Fatalf("expected legacy fixture with omitted scope, got %q", orig.Scope)
	}
	env := newStandingFixture(t, "demo", orig, 2)

	stop := startStandingTestDaemon(t, env)
	defer stop()
	if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
		t.Fatal(err)
	}

	origPolBytes, _ := os.ReadFile(env.policyPath)
	origProfBytes, _ := os.ReadFile(env.profilePath)

	// 1. Dry-run previews repository-wide transition and authority boundary without modifying files.
	dryRes, err := executeStandingScope(t.Context(), standingScopeOptions{
		stateDir:   env.stateDir,
		project:    "demo",
		repository: true,
		dryRun:     true,
	}, standingRenewDeps{
		now: func() time.Time { return now },
		confirm: func(_, _ string) (bool, error) {
			t.Fatal("dry-run must not prompt for confirmation")
			return false, nil
		},
	})
	if err != nil {
		t.Fatalf("standing scope dry-run failed: %v", err)
	}
	if !dryRes.DryRun || dryRes.PreviousScope != publish.StandingScopePaths || dryRes.NewScope != publish.StandingScopeRepository ||
		len(dryRes.NewAllowedPaths) != 0 || !dryRes.Expired || !dryRes.Exhausted {
		t.Fatalf("unexpected dry-run scope result: %+v", dryRes)
	}
	if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPolBytes) {
		t.Fatal("dry-run modified policy.json")
	}
	if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProfBytes) {
		t.Fatal("dry-run modified profile")
	}

	// 2. Guided transition to repository-wide scope requires explicit typed phrase,
	// preserves expiry/attempts/ledger/pins verbatim, re-registers, and leaves project paused.
	var sawSummary, sawExpected string
	res, err := executeStandingScope(t.Context(), standingScopeOptions{
		stateDir:   env.stateDir,
		project:    "demo",
		repository: true,
	}, standingRenewDeps{
		now: func() time.Time { return now },
		confirm: func(summary, expected string) (bool, error) {
			sawSummary, sawExpected = summary, expected
			return true, nil
		},
	})
	if err != nil {
		t.Fatalf("standing scope -repository failed: %v", err)
	}
	if sawExpected != "authorize repository scope demo" {
		t.Fatalf("unexpected confirmation phrase: %q", sawExpected)
	}
	for _, want := range []string{
		"draft pull request proposals across the repository only",
		"Does NOT grant permission to merge, deploy, modify GitHub Actions workflows",
		"AGENTS.md",
		"cumulative ledger never reset or refunded",
	} {
		if !strings.Contains(sawSummary, want) {
			t.Fatalf("scope confirmation summary missing %q:\n%s", want, sawSummary)
		}
	}
	if res.NewScope != publish.StandingScopeRepository || !res.DaemonRegistered || !res.ProjectPaused ||
		res.AttemptsUsed != 2 || res.AttemptLimit != 2 {
		t.Fatalf("unexpected scope update result: %+v", res)
	}
	if count, err := countAttempts(env.standingDir); err != nil || count != 2 {
		t.Fatalf("attempt ledger altered during scope change: count=%d err=%v", count, err)
	}

	// Verify output guides explicit owner renew + resume.
	var textBuf bytes.Buffer
	ctlOp := operatorCommands{routineCmd: "basecamp-ctl", adminCmd: "basecamp"}
	if err := formatStandingScopeText(&textBuf, res, ctlOp); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(textBuf.String(), "basecamp-ctl project resume demo") ||
		!strings.Contains(textBuf.String(), "basecamp standing renew demo") {
		t.Fatalf("scope output missing renew/resume guidance:\n%s", textBuf.String())
	}

	// Verify policy file has scope="repository", no allowed_paths, mode 0600, and all other fields intact.
	reloaded, rawPol, err := readStrictStandingPolicy(env.policyPath, env.standingDir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Scope != publish.StandingScopeRepository || len(reloaded.AllowedPaths) != 0 ||
		strings.Contains(string(rawPol), "allowed_paths") ||
		!reloaded.ExpiresAt.Equal(orig.ExpiresAt) || reloaded.MaxAttempts != orig.MaxAttempts ||
		reloaded.Repository != orig.Repository || reloaded.RepositoryID != orig.RepositoryID ||
		reloaded.ImageSHA256 != orig.ImageSHA256 || reloaded.PublisherSHA256 != orig.PublisherSHA256 ||
		reloaded.Subscription.Model != orig.Subscription.Model {
		t.Fatalf("policy after scope update had unexpected fields: %+v\n%s", reloaded, rawPol)
	}
	if info, err := os.Lstat(env.policyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("policy lost 0600 permissions: %v %v", info, err)
	}

	// Standing inspect reports repository scope cleanly.
	inspected, err := inspectStandingProject(env.stateDir, "demo", now)
	if err != nil || !inspected.DigestMatch || inspected.Scope != publish.StandingScopeRepository || len(inspected.AllowedPaths) != 0 {
		t.Fatalf("unexpected inspect after scope update: %+v err=%v", inspected, err)
	}

	// Daemon shows project paused with repository scope.
	rawPV, err := control.Request(t.Context(), env.stateDir, "GET", "/projects/demo", nil)
	if err != nil {
		t.Fatal(err)
	}
	var pv control.ProjectView
	if err := json.Unmarshal(rawPV, &pv); err != nil {
		t.Fatal(err)
	}
	if !pv.Paused || pv.Profile == nil || pv.Profile.Scope != publish.StandingScopeRepository || len(pv.Profile.AllowedPaths) != 0 {
		t.Fatalf("daemon did not observe paused repository-wide project: %+v", pv)
	}

	// 3. Subsequent standing renew preserves repository-wide scope verbatim.
	renewRes, err := executeStandingRenew(t.Context(), standingRenewOptions{
		stateDir:    env.stateDir,
		project:     "demo",
		extend:      24 * time.Hour,
		addAttempts: 3,
	}, standingRenewDeps{
		now:     func() time.Time { return now },
		confirm: func(_, _ string) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatalf("standing renew on repository-wide policy failed: %v", err)
	}
	if renewRes.Scope != publish.StandingScopeRepository || len(renewRes.AllowedPaths) != 0 || !renewRes.ProjectPaused {
		t.Fatalf("standing renew altered repository-wide scope or unpaused project: %+v", renewRes)
	}

	// 4. Explicit owner resume makes the repository-wide project ready.
	resumedRaw, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/resume", nil)
	if err != nil {
		t.Fatal(err)
	}
	var resumedPV control.ProjectView
	_ = json.Unmarshal(resumedRaw, &resumedPV)
	if resumedPV.Paused || resumedPV.Profile == nil || !resumedPV.Profile.Allowed ||
		resumedPV.Profile.Scope != publish.StandingScopeRepository {
		t.Fatalf("expected resumed repository-wide project to be ready: %+v", resumedPV)
	}

	// 5. Guided narrowing back from repository -> explicit paths scope works and re-pauses project.
	narrowRes, err := executeStandingScope(t.Context(), standingScopeOptions{
		stateDir: env.stateDir,
		project:  "demo",
		pathsSet: true,
		paths:    []string{"docs/control.md"},
	}, standingRenewDeps{
		now: func() time.Time { return now },
		confirm: func(_, expected string) (bool, error) {
			if expected != "authorize paths scope demo" {
				return false, fmt.Errorf("unexpected phrase %q", expected)
			}
			return true, nil
		},
	})
	if err != nil {
		t.Fatalf("standing scope narrowing failed: %v", err)
	}
	if narrowRes.PreviousScope != publish.StandingScopeRepository || narrowRes.NewScope != publish.StandingScopePaths ||
		!slices.Equal(narrowRes.NewAllowedPaths, []string{"docs/control.md"}) || !narrowRes.ProjectPaused {
		t.Fatalf("unexpected narrowed scope result: %+v", narrowRes)
	}

	// 6. CLI flag parsing supports flexible placement and comma-separated -paths in dry-run mode.
	if err := runStanding(t.Context(), []string{"scope", "demo", "-state", env.stateDir, "-paths", "docs/control.md,docs/roadmap.md", "-dry-run", "-json"}); err != nil {
		t.Fatalf("runStanding scope CLI dry-run failed: %v", err)
	}
	if err := runStanding(t.Context(), []string{"-state", env.stateDir, "scope", "-repository", "-dry-run", "demo"}); err != nil {
		t.Fatalf("runStanding pre-state scope -repository dry-run failed: %v", err)
	}
}

func TestStandingScopeAdversarialAndFailureSafety(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("declined confirmation leaves files untouched", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(time.Hour), 2), 0)
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		_, err := executeStandingScope(t.Context(), standingScopeOptions{
			stateDir: env.stateDir, project: "demo", repository: true,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return false, nil },
		})
		if err == nil || !strings.Contains(err.Error(), "canceled") {
			t.Fatalf("expected cancel error, got %v", err)
		}
		if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPol) {
			t.Fatal("declined scope update modified policy")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("declined scope update modified profile")
		}
	})

	t.Run("refuses invalid flag combinations, invalid paths, and no-op updates", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(time.Hour), 2), 0)
		for _, tc := range []struct {
			name string
			opts standingScopeOptions
		}{
			{"neither flag", standingScopeOptions{stateDir: env.stateDir, project: "demo", dryRun: true}},
			{"both flags", standingScopeOptions{stateDir: env.stateDir, project: "demo", repository: true, pathsSet: true, paths: []string{"docs/control.md"}, dryRun: true}},
			{"empty paths", standingScopeOptions{stateDir: env.stateDir, project: "demo", pathsSet: true, paths: []string{""}, dryRun: true}},
			{"duplicate paths", standingScopeOptions{stateDir: env.stateDir, project: "demo", pathsSet: true, paths: []string{"docs/control.md", "docs/control.md"}, dryRun: true}},
			{"source file in -paths", standingScopeOptions{stateDir: env.stateDir, project: "demo", pathsSet: true, paths: []string{"cmd/basecamp/main.go"}, dryRun: true}},
			{"hidden file in -paths", standingScopeOptions{stateDir: env.stateDir, project: "demo", pathsSet: true, paths: []string{".hidden.md"}, dryRun: true}},
			{"no-op identical paths", standingScopeOptions{stateDir: env.stateDir, project: "demo", pathsSet: true, paths: []string{"docs/control.md", "docs/roadmap.md"}, dryRun: true}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := executeStandingScope(t.Context(), tc.opts, standingRenewDeps{now: func() time.Time { return now }}); err == nil {
					t.Fatalf("expected failure for %s", tc.name)
				}
			})
		}
	})

	t.Run("refuses stale policy SHA-256 pin and stale daemon profile pin", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(time.Hour), 2), 0)
		origPol, _ := os.ReadFile(env.policyPath)
		if err := os.WriteFile(env.policyPath, append(slices.Clone(origPol), '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := executeStandingScope(t.Context(), standingScopeOptions{
			stateDir: env.stateDir, project: "demo", repository: true,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
		}); err == nil || !strings.Contains(err.Error(), "SHA-256") {
			t.Fatalf("expected stale policy digest refusal, got %v", err)
		}

		// Restore policy, register on daemon, then drift profile on disk so daemon pin is stale.
		if err := os.WriteFile(env.policyPath, origPol, 0o600); err != nil {
			t.Fatal(err)
		}
		stop := startStandingTestDaemon(t, env)
		defer stop()
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
			t.Fatal(err)
		}
		origProf, _ := os.ReadFile(env.profilePath)
		if err := os.WriteFile(env.profilePath, append(slices.Clone(origProf), '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := executeStandingScope(t.Context(), standingScopeOptions{
			stateDir: env.stateDir, project: "demo", repository: true,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
		}); err == nil || !strings.Contains(err.Error(), "registered pin") {
			t.Fatalf("expected stale daemon pin refusal, got %v", err)
		}
	})

	t.Run("refuses scope update while active job exists on daemon", func(t *testing.T) {
		env := newStandingFixture(t, "active-scope", sampleStandingPolicy(now.Add(time.Hour), 2), 0)
		ctx, cancel := context.WithCancel(t.Context())
		blockRun := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- control.Serve(ctx, env.stateDir, blockingControlRunner{
				inner: projectRunner{dir: env.profilesDir, allowStanding: true},
				block: blockRun,
			})
		}()
		t.Cleanup(func() {
			close(blockRun)
			cancel()
			<-done
		})
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := control.Request(t.Context(), env.stateDir, "GET", "/status", nil); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "active-scope"}); err != nil {
			t.Fatal(err)
		}
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/active-scope/resume", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/active-scope/jobs", map[string]string{"task": "running task"}); err != nil {
			t.Fatal(err)
		}
		if _, err := executeStandingScope(t.Context(), standingScopeOptions{
			stateDir: env.stateDir, project: "active-scope", repository: true,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
		}); err == nil || !strings.Contains(err.Error(), "active or queued job") {
			t.Fatalf("expected active job refusal for scope update, got %v", err)
		}
	})

	t.Run("interrupted scope update rolls back pre-rename profile failure and fails closed on post-rename sync failure", func(t *testing.T) {
		// Case A: pre-rename profile failure rolls back policy.json cleanly.
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(time.Hour), 2), 0)
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		stop := startStandingTestDaemon(t, env)
		defer stop()
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
			t.Fatal(err)
		}
		_, err := executeStandingScope(t.Context(), standingScopeOptions{
			stateDir: env.stateDir, project: "demo", repository: true,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
			writeHooks: &atomicWriteHooks{
				beforeRename: func(dest string, _ int) error {
					if dest == env.profilePath {
						return errors.New("injected profile pre-rename failure")
					}
					return nil
				},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "rolled back") {
			t.Fatalf("expected rollback on profile pre-rename failure, got %v", err)
		}
		if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPol) {
			t.Fatal("policy.json was not rolled back after interrupted scope update")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("profile changed despite pre-rename failure")
		}

		// Case B: post-rename policy dir-sync failure leaves daemon fail-closed on standing_policy_modified.
		_, err = executeStandingScope(t.Context(), standingScopeOptions{
			stateDir: env.stateDir, project: "demo", repository: true,
		}, standingRenewDeps{
			now:     func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) { return true, nil },
			writeHooks: &atomicWriteHooks{
				afterRename: func(dest string, _ int) error {
					if dest == env.policyPath {
						return errors.New("injected policy dir-sync failure")
					}
					return nil
				},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "was replaced on disk, but parent directory sync failed") {
			t.Fatalf("expected post-rename durability error, got %v", err)
		}
		rawPV, getErr := control.Request(t.Context(), env.stateDir, "GET", "/projects/demo", nil)
		if getErr != nil {
			t.Fatal(getErr)
		}
		var pv control.ProjectView
		_ = json.Unmarshal(rawPV, &pv)
		if !pv.Paused || !slices.Contains(pv.BlockedReasons, control.ReasonStandingPolicyModified) {
			t.Fatalf("expected daemon fail-closed on standing_policy_modified after interrupted scope update, got %+v", pv)
		}
	})

	t.Run("concurrent mutation during scope confirmation fails closed without writing", func(t *testing.T) {
		env := newStandingFixture(t, "demo", sampleStandingPolicy(now.Add(time.Hour), 2), 0)
		stop := startStandingTestDaemon(t, env)
		defer stop()
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]string{"id": "demo"}); err != nil {
			t.Fatal(err)
		}
		if _, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/resume", nil); err != nil {
			t.Fatal(err)
		}
		origPol, _ := os.ReadFile(env.policyPath)
		origProf, _ := os.ReadFile(env.profilePath)
		_, err := executeStandingScope(t.Context(), standingScopeOptions{
			stateDir: env.stateDir, project: "demo", repository: true,
		}, standingRenewDeps{
			now: func() time.Time { return now },
			confirm: func(_, _ string) (bool, error) {
				if _, pErr := control.Request(t.Context(), env.stateDir, "POST", "/projects/demo/pause", nil); pErr != nil {
					return false, pErr
				}
				return true, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "paused independently") {
			t.Fatalf("expected concurrent pause refusal during scope confirmation, got %v", err)
		}
		if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPol) {
			t.Fatal("policy modified despite concurrent pause during confirmation")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("profile modified despite concurrent pause during confirmation")
		}
	})
}
