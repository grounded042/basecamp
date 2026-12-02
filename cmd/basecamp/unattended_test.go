package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/codex"
	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/tart"
)

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "softnet" {
		if err := tart.RunPacketSink(os.Args[1:]); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestStandingAuthorizationChargesAttemptsBeforeWork(t *testing.T) {
	dir := t.TempDir()
	lock, err := lockUnattended(dir)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := lockUnattended(dir); err == nil {
		other.Close()
		t.Fatal("accepted concurrent unattended process")
	}
	if err := reserveAttempt(dir, "approved-1", 2); err != nil {
		t.Fatal(err)
	}
	lock.Close()
	lock, err = lockUnattended(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := reserveAttempt(dir, "approved-1", 2); err == nil {
		t.Fatal("admitted an already attempted job")
	}
	if err := reserveAttempt(dir, "approved-2", 2); err != nil {
		t.Fatal(err)
	}
	if err := reserveAttempt(dir, "approved-3", 2); err == nil {
		t.Fatal("admitted a job after budget exhaustion")
	}
}

func TestStandingAuthorizationRefusesUntrustedFiles(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policy, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openPrivate(policy, os.O_RDONLY); err == nil {
		t.Fatal("read a broad policy file")
	}
	if err := os.Chmod(policy, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked.json")
	if err := os.Symlink(policy, link); err != nil {
		t.Fatal(err)
	}
	if _, err := openPrivate(link, os.O_RDONLY); err == nil {
		t.Fatal("followed a policy symlink")
	}
}

func TestStandingUsageConditions(t *testing.T) {
	now := time.Now()
	p := standingPolicy{ExpiresAt: now.Add(time.Hour), IncludedUsageOnly: true, MaxAttempts: 2}
	if err := p.checkUsage(now); err != nil {
		t.Fatal(err)
	}
	if err := p.checkUsage(p.ExpiresAt); err == nil {
		t.Fatal("accepted expired standing scope")
	}
	p.IncludedUsageOnly = false
	if err := p.checkUsage(now); err == nil {
		t.Fatal("accepted unchecked provider billing")
	}
}

func TestLiveStandingDraft(t *testing.T) {
	image, digest := os.Getenv("BASECAMP_CODEX_IMAGE"), os.Getenv("BASECAMP_CODEX_SHA256")
	native, tartBin := os.Getenv("BASECAMP_CODEX_NATIVE"), os.Getenv("BASECAMP_TART")
	if image == "" || digest == "" || native == "" || tartBin == "" {
		t.Skip("set the reviewed image, checksum, native Codex and Tart paths")
	}
	dir, err := os.MkdirTemp("/private/tmp", "bc-standing-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, pattern := range []string{"basecamp-job-*", "basecamp-codex-*", "basecamp-draft-*", "basecamp-publish-*"} {
			if found, err := filepath.Glob(filepath.Join(dir, pattern)); err != nil || len(found) != 0 {
				t.Errorf("temporary runtime data remains in %s: %v %v", dir, found, err)
				return
			}
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	t.Setenv("TMPDIR", dir)
	t.Setenv("ACCESS_TOKEN", "host-only-token-canary")
	t.Setenv("GH_TOKEN", "host-only-github-canary")
	ctx := context.Background()
	source := filepath.Join(dir, "repo")
	if err := os.Mkdir(source, 0o700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		t.Helper()
		out, err := gitinput.Command(ctx, "/usr/bin/git", source, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("fixture Git %s: %v: %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "--quiet", "--template=", "--initial-branch=main")
	git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "--allow-empty", "-m", "base")
	base := git("rev-parse", "main")
	canary := filepath.Join(source, "host-only.txt")
	if err := os.WriteFile(canary, []byte("host working copy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// This publisher fixture validates the host handoff. The internal/publish
	// suite separately exercises real publisher policy against synthetic GitHub.
	const jobID = "2798f69adf504223ac36a436"
	publisher, received := filepath.Join(dir, "publisher"), filepath.Join(dir, "received.patch")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
test ! -t 0
test -z "${ACCESS_TOKEN-}${GH_TOKEN-}"
test "$1 $2" = 'publish -confirm-publish'
shift 2
while [ "$#" -gt 0 ]; do
  case "$1" in
    -base) test "$2" = %q ;;
    -repo) test "$2" = 'owner/repo' ;;
    -job-id) test "$2" = %q ;;
    -patch) /bin/cat "$2" > %q ;;
    -patch-sha256) sum=$(/usr/bin/shasum -a 256 %q); test "${sum%%%% *}" = "$2" ;;
  esac
  shift 2
done
printf 'Draft pull request https://github.com/owner/repo/pull/9\n'
`, base, jobID, received, received)
	if err := os.WriteFile(publisher, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	p := standingPolicy{ExpiresAt: time.Now().Add(3 * time.Minute), MaxAttempts: 1, IncludedUsageOnly: true,
		Tart: tartBin, Image: image, ImageSHA256: digest, Codex: native, Source: source, Repository: "owner/repo",
		RepositoryID: 1, AppID: 2, InstallationID: 3, CIAppID: 4, Check: "fixture-check", GitHubHome: dir,
		AppKeychain: filepath.Join(dir, "unused.keychain-db"), Publisher: publisher,
		PublisherSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(script))),
		AllowedPaths:    []string{"basecamp-command.txt", "basecamp-patch.txt"}}
	var output draftOutput
	var progress []string
	if err := p.executeJob(ctx, dir, "Exercise the offline synthetic model", nil, codex.Agent{Binary: native},
		standingExecution{id: jobID, output: &output, audit: io.Discard, status: func(event string) error {
			progress = append(progress, event)
			return nil
		}}); err != nil {
		t.Fatal(err)
	}
	if receipt := output.review(p.Repository); receipt == nil || receipt.URL != "https://github.com/owner/repo/pull/9" || len(progress) != 2 {
		t.Fatal("standing execution did not return the draft receipt and progress")
	}
	if _, err := os.Stat(filepath.Join(dir, "attempt-"+jobID)); err != nil {
		t.Fatal("standing execution did not charge the same job ID")
	}
	patch, err := os.ReadFile(received)
	if err != nil || !bytes.Contains(patch, []byte("+BASECAMP_GUEST_SHELL_OK")) || !bytes.Contains(patch, []byte("+BASECAMP_GUEST_PATCH_OK")) {
		t.Fatalf("missing exact worker handoff: %v", err)
	}
	if git("rev-parse", "main") != base || git("status", "--porcelain") != "?? host-only.txt" {
		t.Fatal("source commit or working copy changed")
	}
	if got, err := os.ReadFile(canary); err != nil || string(got) != "host working copy\n" {
		t.Fatal("host canary changed")
	}
	if err := p.execute(ctx, dir, "A second job", nil, codex.Agent{Binary: native}); err == nil || !strings.Contains(err.Error(), "allowance exhausted") {
		t.Fatalf("subsequent job exceeded the approved budget: %v", err)
	}
}
