package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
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

func TestStandingEnroll(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *standingEnrollOptions, standingFixtureEnv, string, *standingEnrollDeps)
		want   string
	}{
		{name: "enroll"},
		{name: "dry run", change: func(_ *testing.T, o *standingEnrollOptions, _ standingFixtureEnv, _ string, _ *standingEnrollDeps) {
			o.dryRun = true
		}},
		{name: "declined", want: "enrollment canceled", change: func(_ *testing.T, _ *standingEnrollOptions, _ standingFixtureEnv, _ string, d *standingEnrollDeps) {
			d.confirm = func(_, _ string) (bool, error) { return false, nil }
		}},
		{name: "missing GitHub signing key", want: "GitHub App or target check failed", change: func(_ *testing.T, _ *standingEnrollOptions, _ standingFixtureEnv, _ string, d *standingEnrollDeps) {
			// No App key is enrolled in this test store. The real verifier
			// must fail locally before initiating any network requests.
			d.verifyTarget = publish.VerifyEnrollmentTarget
		}},
		{name: "missing SIWC", want: "no standing subscription session is enrolled", change: func(t *testing.T, _ *standingEnrollOptions, _ standingFixtureEnv, session string, _ *standingEnrollDeps) {
			if err := os.Remove(session); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "invalidated SIWC", want: "SIWC session not ready", change: func(t *testing.T, _ *standingEnrollOptions, _ standingFixtureEnv, session string, _ *standingEnrollDeps) {
			if err := os.WriteFile(session, []byte(`{"status":"reauth_required"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "invalid project", want: "distinct valid", change: func(_ *testing.T, o *standingEnrollOptions, _ standingFixtureEnv, _ string, _ *standingEnrollDeps) {
			o.project = "../new"
		}},
		{name: "invalid repository", want: "expected valid GitHub", change: func(_ *testing.T, o *standingEnrollOptions, _ standingFixtureEnv, _ string, _ *standingEnrollDeps) {
			o.target.Repository = "https://github.com/owner/new"
		}},
		{name: "invalid branch", want: "invalid Git branch", change: func(_ *testing.T, o *standingEnrollOptions, _ standingFixtureEnv, _ string, _ *standingEnrollDeps) {
			o.target.TargetBranch = "../main"
		}},
		{name: "invalid scope", want: "valid -paths allowlist", change: func(_ *testing.T, o *standingEnrollOptions, _ standingFixtureEnv, _ string, _ *standingEnrollDeps) {
			o.paths = []string{".github/workflows/checks.yml"}
		}},
		{name: "invalid model", want: control.ReasonStandingModelInvalid, change: func(_ *testing.T, o *standingEnrollOptions, _ standingFixtureEnv, _ string, _ *standingEnrollDeps) {
			o.model = "not a slug"
		}},
		{name: "invalid attempts", want: "1–100 attempts", change: func(_ *testing.T, o *standingEnrollOptions, _ standingFixtureEnv, _ string, _ *standingEnrollDeps) {
			o.attempts = 101
		}},
		{name: "expired", want: "unexpired included-usage", change: func(_ *testing.T, o *standingEnrollOptions, _ standingFixtureEnv, _ string, _ *standingEnrollDeps) {
			o.expires = "2000-01-01T00:00:00Z"
		}},
		{name: "duplicate repository", want: "already has authorization", change: func(_ *testing.T, o *standingEnrollOptions, _ standingFixtureEnv, _ string, _ *standingEnrollDeps) {
			o.target.RepositoryID = 77
		}},
		{name: "profile installation failure", want: "synthetic write failure", change: func(_ *testing.T, _ *standingEnrollOptions, _ standingFixtureEnv, _ string, d *standingEnrollDeps) {
			d.writeHooks = &atomicWriteHooks{beforeRename: func(dest string, _ int) error {
				if strings.HasSuffix(dest, "/new.json") {
					return errors.New("synthetic write failure")
				}
				return nil
			}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, env, source, session := newEnrollmentFixture(t)
			var summary, preview bytes.Buffer
			var requestedBranches []string
			confirmed := false
			deps := standingEnrollDeps{
				verifyTarget: func(_ context.Context, r publish.Request) (string, error) {
					if r.Repository != "owner/new" || r.RepositoryID != 123 || r.Source != opts.target.Source ||
						r.AppID != source.AppID || r.InstallationID != source.InstallationID || r.KeyDir != source.AppKeyDir {
						t.Fatalf("unexpected target or credential selection: %+v", r)
					}
					requestedBranches = append(requestedBranches, r.TargetBranch)
					return "trunk", nil
				},
				confirm: func(shown, expected string) (bool, error) {
					if expected != "enroll new" {
						t.Fatalf("unexpected confirmation phrase %q", expected)
					}
					confirmed = true
					summary.WriteString(shown)
					assertEnrollmentAbsent(t, env)
					return true, nil
				},
			}
			if tc.change != nil {
				tc.change(t, &opts, env, session, &deps)
			}
			before := readEnrollmentFiles(t, env, source, session)
			err := executeStandingEnroll(t.Context(), opts, &preview, deps)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("want %q, got %v", tc.want, err)
				}
				if confirmed && deps.writeHooks == nil {
					t.Fatal("requested confirmation despite invalid inputs or missing credentials")
				}
				assertEnrollmentAbsent(t, env)
				assertFilesUnchanged(t, before)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if opts.dryRun {
				if confirmed || !slices.Equal(requestedBranches, []string{""}) {
					t.Fatalf("unexpected dry-run verification/confirmation: %v %t", requestedBranches, confirmed)
				}
				assertEnrollmentAbsent(t, env)
				assertFilesUnchanged(t, before)
				summary = preview
			} else {
				if !confirmed || !slices.Equal(requestedBranches, []string{"", "trunk"}) {
					t.Fatalf("branch verification did not pin the confirmed branch: %v", requestedBranches)
				}
				delete(before, filepath.Join(env.stateDir, "state.json"))
				assertFilesUnchanged(t, before)
				assertEnrolledProject(t, opts, env, source)
			}
			for _, want := range []string{"owner/new (id 123)", "trunk", "repository (draft PR proposals only", source.Subscription.Model,
				"included only", "0/3 used", opts.expires, "scoped token revoked", "local renewable session present", "starts paused"} {
				if !strings.Contains(summary.String(), want) {
					t.Errorf("preview omitted %q: %s", want, summary.String())
				}
			}
			if strings.Contains(summary.String(), "synthetic-refresh-token") {
				t.Fatal("preview exposed credential contents")
			}
		})
	}
}

func newEnrollmentFixture(t *testing.T) (standingEnrollOptions, standingFixtureEnv, standingPolicy, string) {
	t.Helper()
	source := sampleStandingPolicy(time.Now().Add(-time.Hour), 2)
	env := newStandingFixture(t, "existing", source, 2)
	realState, err := filepath.EvalSymlinks(env.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	secrets := filepath.Join(realState, "secrets")
	source.AppKeyDir = filepath.Join(secrets, "github-app")
	source.Subscription.StoreDir = filepath.Join(secrets, "siwc")
	source.Subscription.Registration = filepath.Join(secrets, "registration.json")
	for _, dir := range []string{secrets, source.AppKeyDir, source.Subscription.StoreDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	session := filepath.Join(source.Subscription.StoreDir, "session.json")
	for path, record := range map[string]any{
		source.Subscription.Registration: siwc.RegistrationRecord{
			HostID: "urn:uuid:12345678-1234-1234-1234-123456789abc", ClientID: "oaiapp_fixture", Subject: "fixture-subject",
		},
		session: siwc.SessionRecord{
			Version: 1, ClientID: "oaiapp_fixture", Subject: "fixture-subject", Status: siwc.StatusConnected,
			Scopes:      []string{"chatgpt.tokens.use.direct", "resource.invoke"},
			Credentials: &siwc.StoredCredentials{RefreshToken: "synthetic-refresh-token"},
		},
	} {
		data, _ := json.Marshal(record)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rewriteStandingFixturePolicyForEnroll(t, env, source)
	t.Cleanup(startStandingTestDaemon(t, env))
	for _, path := range []string{"/projects", "/projects/existing/resume"} {
		var input any
		if path == "/projects" {
			input = map[string]string{"id": "existing"}
		}
		if _, err := control.Request(t.Context(), env.stateDir, "POST", path, input); err != nil {
			t.Fatal(err)
		}
	}
	return standingEnrollOptions{
		state: env.stateDir, project: "new", from: "existing", attempts: 3, repositoryWide: true,
		expires: time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		target:  publish.Request{Repository: "owner/new", RepositoryID: 123, Source: filepath.Join(realState, "mirror.git")},
	}, env, source, session
}

func rewriteStandingFixturePolicyForEnroll(t *testing.T, env standingFixtureEnv, source standingPolicy) {
	t.Helper()
	data, err := marshalPrettyJSON(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFileAtomicWithHooks(env.policyPath, data, nil, 1); err != nil {
		t.Fatal(err)
	}
	p, _, err := readStrictStandingPolicy(env.policyPath, env.standingDir)
	if err != nil {
		t.Fatal(err)
	}
	data, err = marshalPrettyJSON(projectGrant{Mode: "standing", Policy: env.policyPath, SHA256: p.policyDigest})
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFileAtomicWithHooks(env.profilePath, data, nil, 1); err != nil {
		t.Fatal(err)
	}
}

func assertEnrollmentAbsent(t *testing.T, env standingFixtureEnv) {
	t.Helper()
	for _, path := range []string{filepath.Join(env.standingDir, "123"), filepath.Join(env.profilesDir, "new.json")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("new authorization path exists or cannot be inspected: %v", err)
		}
	}
	var apiErr *control.APIError
	_, err := control.Request(t.Context(), env.stateDir, "GET", "/projects/new", nil)
	if !errors.As(err, &apiErr) || apiErr.Code != control.ErrCodeProjectNotFound {
		t.Fatalf("expected missing project: %v", err)
	}
}

func readEnrollmentFiles(t *testing.T, env standingFixtureEnv, source standingPolicy, session string) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	for _, path := range []string{env.policyPath, env.profilePath, filepath.Join(env.stateDir, "state.json"),
		filepath.Join(env.standingDir, "attempt-attempt01"), filepath.Join(env.standingDir, "attempt-attempt02"),
		source.Subscription.Registration, session, filepath.Join(source.Subscription.StoreDir, "session.lock")} {
		data, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		files[path] = data
	}
	return files
}

func assertFilesUnchanged(t *testing.T, before map[string][]byte) {
	t.Helper()
	for path, expected := range before {
		data, err := os.ReadFile(path)
		if expected == nil && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !bytes.Equal(data, expected) || (data == nil) != (expected == nil) {
			t.Errorf("existing file changed: %s", path)
		}
	}
}

func assertEnrolledProject(t *testing.T, opts standingEnrollOptions, env standingFixtureEnv, source standingPolicy) {
	t.Helper()
	inspect, err := inspectStandingProject(env.stateDir, "new", time.Now())
	if err != nil || !inspect.DigestMatch || inspect.AttemptsUsed != 0 || inspect.AttemptLimit != 3 ||
		inspect.TargetBranch != "trunk" || inspect.RepositoryID != 123 || inspect.Scope != publish.StandingScopeRepository ||
		!inspect.IncludedUsageOnly || inspect.Model != source.Subscription.Model || inspect.ExpiresAt.Format(time.RFC3339) != opts.expires {
		t.Fatalf("unexpected pinned enrollment: %+v, %v", inspect, err)
	}
	p, _, err := readStrictStandingPolicy(inspect.PolicyPath, filepath.Dir(inspect.PolicyPath))
	if err != nil || p.Subscription.StoreDir != source.Subscription.StoreDir || p.Subscription.Registration != source.Subscription.Registration ||
		p.AppKeyDir != source.AppKeyDir || p.Source != opts.target.Source || p.PublisherSHA256 != source.PublisherSHA256 {
		t.Fatalf("new grant did not reuse the expected credentials and tool pins: %v", err)
	}
	for id, paused := range map[string]bool{"new": true, "existing": false} {
		raw, err := control.Request(t.Context(), env.stateDir, "GET", "/projects/"+id, nil)
		var project control.ProjectView
		if err != nil || json.Unmarshal(raw, &project) != nil || project.Paused != paused || project.Profile == nil ||
			(id == "existing" && project.Profile.AttemptsUsed != 2) || (id == "new" && project.Pin != inspect.ProfileSHA256) {
			t.Fatalf("unexpected project %q registry state: %+v, %v", id, project, err)
		}
	}
	_, err = control.Request(t.Context(), env.stateDir, "POST", "/projects/new/jobs", map[string]string{"task": "Do not run"})
	var apiErr *control.APIError
	if !errors.As(err, &apiErr) || !slices.Contains(apiErr.Reasons, control.ReasonProjectPaused) {
		t.Fatalf("daemon did not reject submission to the newly enrolled paused project: %v", err)
	}
	if _, err := control.Request(t.Context(), env.stateDir, "POST", "/standing/enroll", nil); err == nil {
		t.Fatal("enrollment unexpectedly exposed through the control API")
	}
	_, err = control.Request(t.Context(), env.stateDir, "POST", "/projects", map[string]any{"id": "new", "create_only": true})
	if !errors.As(err, &apiErr) || apiErr.Code != control.ErrCodeProjectExists {
		t.Fatalf("create-only registration did not protect the existing project: %v", err)
	}
	raw, err := control.Request(t.Context(), env.stateDir, "POST", "/projects/new/resume", nil)
	var project control.ProjectView
	if err != nil || json.Unmarshal(raw, &project) != nil || project.Paused {
		t.Fatalf("explicit owner resume failed: %+v, %v", project, err)
	}
}

func TestStandingEnrollDoesNotOverwriteConcurrentProfile(t *testing.T) {
	opts, env, _, _ := newEnrollmentFixture(t)
	profile := filepath.Join(env.profilesDir, "new.json")
	const existing = `{"mode":"mock"}`
	deps := standingEnrollDeps{
		verifyTarget: func(context.Context, publish.Request) (string, error) { return "trunk", nil },
		confirm:      func(_, _ string) (bool, error) { return true, nil },
		writeHooks: &atomicWriteHooks{beforeRename: func(dest string, _ int) error {
			if dest == profile {
				return os.WriteFile(profile, []byte(existing), 0o600)
			}
			return nil
		}},
	}
	if err := executeStandingEnroll(t.Context(), opts, io.Discard, deps); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected no-clobber failure, got %v", err)
	}
	if data, err := os.ReadFile(profile); err != nil || string(data) != existing {
		t.Fatalf("concurrent profile was not preserved: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(env.standingDir, "123")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("new ledger not rolled back: %v", err)
	}
}
