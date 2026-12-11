package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/publish"
	"github.com/grounded042/basecamp/internal/siwc"
)

func TestStandingEnrollRepository(t *testing.T) {
	stateDir, err := os.MkdirTemp("/tmp", "bc-enroll-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	profiles := filepath.Join(stateDir, "profiles")
	secrets := filepath.Join(stateDir, "secrets")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- control.Serve(ctx, stateDir, projectRunner{
			dir: profiles, secretsDir: secrets, toolPins: &daemonToolPins{},
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := control.Request(t.Context(), stateDir, "GET", "/status", nil); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	const project = "example-repo"
	policy := standingPolicy{
		Repository: "owner/repo", AppID: 5, InstallationID: 6,
		ExpiresAt: time.Now().Add(time.Hour).UTC(), MaxAttempts: 3, IncludedUsageOnly: true,
		Scope: publish.StandingScopePaths, AllowedPaths: []string{"docs/example.md"},
		Subscription: siwc.Config{Model: siwc.DefaultModel},
	}
	resolve := func(_ context.Context, req publish.Request) (publish.RepositoryIdentity, error) {
		if req.RepositoryID != 0 || req.Source != "" || req.Repository != "owner/repo" ||
			req.AppID != 5 || req.InstallationID != 6 || req.KeyDir != filepath.Join(secrets, "github-app") {
			t.Fatalf("unexpected identity lookup: %+v", req)
		}
		return publish.RepositoryIdentity{FullName: "Owner/Repo", ID: 7, DefaultBranch: "release/trunk"}, nil
	}
	profileFile := filepath.Join(profiles, project+".json")
	policyDir := filepath.Join(stateDir, "standing", project)
	confirm := func(approved bool) func(string, string) (bool, error) {
		return func(summary, expected string) (bool, error) {
			for _, path := range []string{profileFile, policyDir} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s exists before explicit approval: %v", path, err)
				}
			}
			for _, field := range []string{
				"Owner/Repo (GitHub ID 7)", "release/trunk", "App 5, installation 6", "single-repository, read-only GitHub token",
				"paths (docs/example.md)", "3 attempts", "included usage only", "explicit resume",
			} {
				if !strings.Contains(summary, field) {
					t.Errorf("missing %q from enrollment summary:\n%s", field, summary)
				}
			}
			if expected != "enroll "+project {
				t.Fatalf("unexpected confirmation phrase %q", expected)
			}
			return approved, nil
		}
	}
	denied := errors.New("GitHub installation does not have access")
	if err := enrollStandingProject(t.Context(), stateDir, project, policy,
		func(context.Context, publish.Request) (publish.RepositoryIdentity, error) {
			return publish.RepositoryIdentity{}, denied
		}, func(string, string) (bool, error) {
			t.Fatal("unauthorized repository reached confirmation")
			return false, nil
		}); !errors.Is(err, denied) {
		t.Fatalf("enrollment error = %v, want %v", err, denied)
	}
	if err := enrollStandingProject(t.Context(), stateDir, project, policy, resolve, confirm(false)); err == nil {
		t.Fatal("declined enrollment was accepted")
	}
	if err := enrollStandingProject(t.Context(), stateDir, project, policy, resolve, confirm(true)); err != nil {
		t.Fatal(err)
	}

	grant, pin, _, err := readStrictProjectGrant(profileFile)
	if err != nil {
		t.Fatal(err)
	}
	p, err := readStandingPolicy(grant.Policy, policyDir, grant.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if p.Source != "" || p.Repository != "Owner/Repo" || p.RepositoryID != 7 ||
		p.TargetBranch != "release/trunk" || p.Subscription.StoreDir != filepath.Join(secrets, "siwc") {
		t.Fatalf("wrong enrolled policy: %+v", p)
	}
	readProject := func(method, suffix string) control.ProjectView {
		t.Helper()
		raw, err := control.Request(t.Context(), stateDir, method, "/projects/"+project+suffix, nil)
		var view control.ProjectView
		if err != nil || json.Unmarshal(raw, &view) != nil {
			t.Fatalf("could not read registered project: %s (%v)", raw, err)
		}
		return view
	}
	if view := readProject("GET", ""); !view.Paused || view.Pin != pin {
		t.Fatalf("confirmed profile was not registered paused: %+v", view)
	}
	if err := reserveAttempt(policyDir, "existing", 3); err != nil {
		t.Fatal(err)
	}
	if err := enrollStandingProject(t.Context(), stateDir, project, policy, resolve, func(string, string) (bool, error) {
		t.Fatal("replacement of existing authorization reached confirmation")
		return false, nil
	}); err == nil {
		t.Fatal("re-enrollment overwrote existing authorization")
	}
	if view := readProject("POST", "/resume"); view.Paused || view.Pin != pin || view.Profile == nil || view.Profile.AttemptsUsed != 1 {
		t.Fatalf("resume changed the grant or attempt ledger: %+v", view)
	}
}
