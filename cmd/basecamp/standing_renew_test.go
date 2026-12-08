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
	now := time.Date(2026, 12, 7, 19, 0, 0, 0, time.UTC)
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
		!res.DaemonRegistered || res.ProjectPaused {
		t.Fatalf("unexpected renew result: %+v", res)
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

	// Daemon now recognizes the renewed project as ready and allows inspection!
	raw, err := control.Request(t.Context(), env.stateDir, "GET", "/projects/demo", nil)
	if err != nil {
		t.Fatal(err)
	}
	var pv control.ProjectView
	if err := json.Unmarshal(raw, &pv); err != nil {
		t.Fatal(err)
	}
	if pv.Paused || pv.Profile == nil || !pv.Profile.Allowed ||
		pv.Profile.AttemptsUsed != 2 || pv.Profile.AttemptLimit != 4 || pv.Profile.AttemptsRemaining != 2 {
		t.Fatalf("daemon did not observe renewed project cleanly: %+v", pv)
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
			now:               func() time.Time { return now },
			confirm:           func(_, _ string) (bool, error) { return true, nil },
			beforeProfileSave: func() error { return errors.New("simulated interruption") },
		})
		if err == nil || !strings.Contains(err.Error(), "rolled back") {
			t.Fatalf("expected rollback error on interruption, got %v", err)
		}
		if got, _ := os.ReadFile(env.policyPath); !bytes.Equal(got, origPol) {
			t.Fatal("policy.json was not rolled back to original bytes")
		}
		if got, _ := os.ReadFile(env.profilePath); !bytes.Equal(got, origProf) {
			t.Fatal("profile unexpectedly changed on interruption")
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
		if err := formatStandingRenewText(&buf, dryRes); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), canary) {
			t.Fatalf("standing renew leaked credential canary:\n%s", buf.String())
		}
	})
}
