package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	if err != nil || p.Allowed || p.AttemptLimit != 1 || p.InferenceRequests != 3 || p.WorkerSeconds != 120 || p.RepositoryID != 7 || p.TargetBranch != "release/v1" || p.Model != siwc.DefaultModel {
		t.Fatalf("disabled standing project displayed unexpected allowances: %+v %v", p, err)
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
