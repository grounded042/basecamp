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

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/publish"
)

func TestDraftPatchApproval(t *testing.T) {
	patch := []byte("fixture patch bytes\n")
	digest := fmt.Sprintf("%x", sha256.Sum256(patch))
	base := strings.Repeat("a", 40)

	for _, tc := range []struct {
		name, reply string
		approved    bool
	}{
		{"exact digest", "publish " + digest + "\n", true},
		{"different digest", "publish " + strings.Repeat("b", 64) + "\n", false},
		{"declined", "\n", false},
		{"truncated", "publish " + digest, false},
		{"oversized", strings.Repeat("a", 128) + "\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			if err := os.Chmod(tmp, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("TMPDIR", tmp)
			t.Setenv("ACCESS_TOKEN", "synthetic-provider-token")
			t.Setenv("GH_TOKEN", "synthetic-github-token")
			log := filepath.Join(tmp, "publisher-args")
			received := filepath.Join(tmp, "publisher-patch")
			metadata := filepath.Join(tmp, "publisher-metadata")
			bin := filepath.Join(tmp, "publisher")
			script := fmt.Sprintf(`#!/bin/sh
set -eu
test -z "${ACCESS_TOKEN-}${GH_TOKEN-}${HOME-}"
printf '%%s\n' "$@" > %q
while [ "$#" -gt 0 ]; do
  if [ "$1" = -patch ]; then
    /bin/cat "$2" > %q
    /bin/cat "$2.pr.json" > %q
    exit 0
  fi
  shift
done
exit 1`, log, received, metadata)
			if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			taskRecordPath := filepath.Join(tmp, "task.json")
			assignment, err := publish.NewTaskAssignment("fixture", "owner/repo", 7, "main", base)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := publish.CreateTaskRecord(taskRecordPath, assignment); err != nil {
				t.Fatal(err)
			}
			draft := draftOptions{
				publisher: bin, publisherDigest: fmt.Sprintf("%x", sha256.Sum256([]byte(script))),
				assignment:     assignment,
				taskRecordPath: taskRecordPath,
				request: publish.Request{
					Repository: "owner/repo", RepositoryID: 7, TargetBranch: "main",
					Source: tmp, Base: base, JobID: "fixture", AppID: 5, InstallationID: 6, KeyDir: tmp,
				},
			}
			var prompt bytes.Buffer
			terminal := struct {
				io.Reader
				io.Writer
			}{strings.NewReader(tc.reply), &prompt}
			summary := "PR title: Clarify release notes\nChanges: Explain the new defaults.\n\n" + strings.Repeat("Full engineering details.\n", 100)
			var retained string
			ctx := execution.WithAgentSummary(t.Context(), func(text string) { retained = text })
			err = draft.reviewAndPublish(ctx, terminal, func(ctx context.Context, w io.Writer) error {
				execution.ReportAgentSummary(ctx, summary)
				_, err := w.Write(patch)
				return err
			})
			if (err == nil) != tc.approved {
				t.Fatalf("review and publish: %v", err)
			}
			if got := prompt.String(); !strings.Contains(got, base) || !strings.Contains(got, digest) {
				t.Fatalf("prompt omitted the pinned base or patch digest: %q", got)
			}
			if retained != summary {
				t.Fatal("draft collection changed the full retained summary")
			}
			paths, err := filepath.Glob(filepath.Join(tmp, "basecamp-draft-*"))
			if err != nil || len(paths) != 0 {
				t.Fatalf("private patch directory remained after completion: %v, %v", paths, err)
			}
			args, err := os.ReadFile(log)
			if !tc.approved {
				if !os.IsNotExist(err) {
					t.Fatal("publisher invoked without approval")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(received); err != nil || !bytes.Equal(got, patch) {
				t.Fatalf("publisher did not receive the exact worker bytes: %v", err)
			}
			if got, err := os.ReadFile(metadata); err != nil || string(got) != `{"title":"Clarify release notes","changes":"Explain the new defaults."}` {
				t.Fatalf("publisher did not receive the separate metadata: %q, %v", got, err)
			}
			if bytes.Contains(args, []byte("Clarify release notes")) {
				t.Fatal("agent text was exposed in publisher arguments")
			}
			pairs := []string{
				"publish\n-confirm-publish\n",
				"-task-record\n" + taskRecordPath + "\n",
				"-patch-sha256\n" + digest + "\n",
				"-source\n" + tmp + "\n",
			}
			for _, pair := range pairs {
				if !bytes.Contains(args, []byte(pair)) {
					t.Fatalf("publisher missed %q: %q", pair, args)
				}
			}
			for _, forbidden := range []string{
				"-repo\n", "-repo-id\n", "-base\n", "-job-id\n", "-target-branch\n",
				"-ci-check\n", "-ci-app-id\n", "-owner-gh\n", "-owner-review-ruleset-id\n",
			} {
				if bytes.Contains(args, []byte(forbidden)) {
					t.Fatalf("publisher received forbidden override or governance flag %q: %q", forbidden, args)
				}
			}
		})
	}
}

func TestReadApprovalCancellation(t *testing.T) {
	input, writer := io.Pipe()
	defer input.Close()
	defer writer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := readApproval(ctx, input, strings.Repeat("a", 64)); err != context.DeadlineExceeded {
		t.Fatalf("approval deadline: got %v, want %v", err, context.DeadlineExceeded)
	}
}

func TestStandingPatchRejectionRecordsCleanupBeforePublisher(t *testing.T) {
	var events []execution.Event
	ctx := execution.WithObserver(t.Context(), func(e execution.Event) error {
		events = append(events, e)
		return nil
	})
	t.Setenv("TMPDIR", t.TempDir())
	draft := draftOptions{structured: true}
	patch := []byte("synthetic invalid patch")
	err := draft.publishPatch(ctx, func(_ context.Context, w io.Writer) error { _, err := w.Write(patch); return err }, func(r publish.Request) error {
		return publish.ValidateStandingPatch(ctx, r, bytes.NewReader(patch), []string{"docs/control.md"})
	})
	if err == nil || len(events) != 3 || events[1].Stage != execution.Patch ||
		events[1].Reason != execution.PatchRejected || events[2].Stage != execution.DraftCleanup ||
		events[2].Outcome != execution.Passed {
		t.Fatalf("unexpected patch rejection evidence: %v", events)
	}
	if entries, err := os.ReadDir(os.TempDir()); err != nil || len(entries) != 0 {
		t.Fatalf("rejected patch left disposable files: %v", err)
	}
}

func TestPublishCLIFlagsRejectGovernanceAndOverrides(t *testing.T) {
	// Removed governance flags must be rejected by basecamp publish.
	for _, flagArgs := range [][]string{
		{"-verify-app", "-ci-check", "checks/test"},
		{"-verify-app", "-ci-app-id", "42"},
		{"-verify-app", "-owner-gh", "/usr/bin/gh"},
		{"-verify-app", "-owner-review-ruleset-id", "3"},
		// Invalid mode combinations must be rejected.
		{"-verify-app", "-confirm-publish"},
		{"-verify-app", "-reconcile"},
		{"-confirm-publish", "-reconcile"},
		{"-verify-app", "-resolve-default-branch"},
		{"-resolve-default-branch", "-reconcile"},
		{"-verify-app", "-out", "/tmp/branch"},
		{"-resolve-default-branch", "-execution-events"},
		// -confirm-publish requires -task-record and rejects override flags.
		{"-confirm-publish", "-repo", "owner/repo", "-repo-id", "7", "-app-id", "5", "-installation-id", "6", "-app-key-dir", "/tmp/keys"},
	} {
		if err := runPublish(t.Context(), flagArgs); err == nil {
			t.Fatalf("expected runPublish(%v) to fail", flagArgs)
		}
	}
}

func TestDraftValidateResolvesDefaultBranchAndPreservesExplicitTarget(t *testing.T) {
	base := strings.Repeat("a", 40)

	t.Run("omitted target branch resolves actual non-main default branch", func(t *testing.T) {
		tmp := t.TempDir()
		callsLog := filepath.Join(tmp, "calls.log")
		bin := filepath.Join(tmp, "publisher")
		script := fmt.Sprintf(`#!/bin/sh
set -eu
printf '%%s\n' "$*" >> %q
[ "$1" = publish ] && [ "$2" = -resolve-default-branch ]
printf 'trunk\n'
`, callsLog)
		if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		d := draftOptions{
			publisher:       bin,
			publisherDigest: fmt.Sprintf("%x", sha256.Sum256([]byte(script))),
			request: publish.Request{
				Repository: "owner/repo", RepositoryID: 7, Source: tmp, Base: base,
				JobID: "non-main-job", AppID: 5, InstallationID: 6, KeyDir: tmp,
			},
		}
		if err := d.validate(t.Context()); err != nil {
			t.Fatalf("draft validate failed: %v", err)
		}
		if d.assignment.TargetBranch != "trunk" || d.request.TargetBranch != "trunk" || d.assignment.PublishBranch != "basecamp/non-main-job" {
			t.Fatalf("unexpected resolved assignment: %+v", d.assignment)
		}
		if data, err := os.ReadFile(callsLog); err != nil || !strings.Contains(string(data), "-resolve-default-branch") {
			t.Fatalf("expected -resolve-default-branch call, got %q (%v)", data, err)
		}
	})

	t.Run("explicit non-default target branch preserved without resolution call", func(t *testing.T) {
		tmp := t.TempDir()
		callsLog := filepath.Join(tmp, "calls.log")
		bin := filepath.Join(tmp, "publisher")
		script := fmt.Sprintf(`#!/bin/sh
printf 'called\n' >> %q
exit 1
`, callsLog)
		if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		d := draftOptions{
			publisher:       bin,
			publisherDigest: fmt.Sprintf("%x", sha256.Sum256([]byte(script))),
			request: publish.Request{
				Repository: "owner/repo", RepositoryID: 7, TargetBranch: "release/2026",
				Source: tmp, Base: base, JobID: "explicit-job", AppID: 5, InstallationID: 6, KeyDir: tmp,
			},
		}
		if err := d.validate(t.Context()); err != nil {
			t.Fatalf("draft validate failed: %v", err)
		}
		if d.assignment.TargetBranch != "release/2026" {
			t.Fatalf("explicit target branch was altered: %+v", d.assignment)
		}
		if _, err := os.Stat(callsLog); !os.IsNotExist(err) {
			t.Fatalf("publisher should not be called when target branch is explicit: %v", err)
		}
	})

	t.Run("failed default branch resolution fails closed without falling back to main", func(t *testing.T) {
		tmp := t.TempDir()
		bin := filepath.Join(tmp, "publisher")
		script := "#!/bin/sh\nexit 1\n"
		if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		d := draftOptions{
			publisher:       bin,
			publisherDigest: fmt.Sprintf("%x", sha256.Sum256([]byte(script))),
			request: publish.Request{
				Repository: "owner/repo", RepositoryID: 7, Source: tmp, Base: base,
				JobID: "fail-job", AppID: 5, InstallationID: 6, KeyDir: tmp,
			},
		}
		if err := d.validate(t.Context()); err == nil {
			t.Fatal("expected draft validate to fail closed when default branch resolution fails")
		}
		if d.assignment.TargetBranch != "" {
			t.Fatalf("unexpected fallback target branch: %+v", d.assignment)
		}
	})
}
