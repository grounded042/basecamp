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
		name, reply          string
		approved             bool
		ownerReviewRulesetID int64
	}{
		{"exact digest", "publish " + digest + "\n", true, 0},
		{"owner review ruleset", "publish " + digest + "\n", true, 12},
		{"different digest", "publish " + strings.Repeat("b", 64) + "\n", false, 0},
		{"declined", "\n", false, 0},
		{"truncated", "publish " + digest, false, 0},
		{"oversized", strings.Repeat("a", 128) + "\n", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			t.Setenv("ACCESS_TOKEN", "synthetic-provider-token")
			t.Setenv("GH_TOKEN", "synthetic-github-token")
			log := filepath.Join(tmp, "publisher-args")
			received := filepath.Join(tmp, "publisher-patch")
			bin := filepath.Join(tmp, "publisher")
			script := fmt.Sprintf(`#!/bin/sh
set -eu
test -z "${ACCESS_TOKEN-}${GH_TOKEN-}"
printf '%%s\n' "$@" > %q
while [ "$#" -gt 0 ]; do
  if [ "$1" = -patch ]; then
    /bin/cat "$2" > %q
    exit 0
  fi
  shift
done
exit 1`, log, received)
			if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			draft := draftOptions{
				publisher: bin, publisherDigest: fmt.Sprintf("%x", sha256.Sum256([]byte(script))),
				request: publish.Request{
					Repository: "owner/repo", Source: tmp, Base: base, JobID: "fixture",
					OwnerReviewRulesetID: tc.ownerReviewRulesetID,
				},
			}
			var prompt bytes.Buffer
			terminal := struct {
				io.Reader
				io.Writer
			}{strings.NewReader(tc.reply), &prompt}
			err := draft.reviewAndPublish(context.Background(), terminal, patch)
			if (err == nil) != tc.approved {
				t.Fatalf("review and publish: %v", err)
			}
			if got := prompt.String(); !strings.Contains(got, base) || !strings.Contains(got, digest) {
				t.Fatalf("prompt omitted the pinned base or patch digest: %q", got)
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
			pairs := []string{
				"publish\n-confirm-publish\n", "-base\n" + base + "\n",
				"-patch-sha256\n" + digest + "\n", "-source\n" + tmp + "\n",
			}
			if tc.ownerReviewRulesetID != 0 {
				pairs = append(pairs, fmt.Sprintf("-owner-review-ruleset-id\n%d\n", tc.ownerReviewRulesetID))
			} else if bytes.Contains(args, []byte("-owner-review-ruleset-id\n")) {
				t.Fatal("ordinary drafts must remain compatible with publishers that lack the optional flag")
			}
			for _, pair := range pairs {
				if !bytes.Contains(args, []byte(pair)) {
					t.Fatalf("publisher missed %q: %q", pair, args)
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
	err := draft.publishPatch(ctx, patch, func(r publish.Request) error {
		return publish.ValidateStandingPatch(ctx, r, patch, []string{"docs/control.md"})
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
