package publish

import (
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/grounded042/basecamp/internal/execution"
)

func TestConfirmRecordedPublicationAfterVisibilityDelay(t *testing.T) {
	const repo, branch, token = "/repos/owner/repo", "basecamp/recovery", "fixture-token"
	base, commit, tree := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	a, err := NewTaskAssignment("recovery", "owner/repo", 7, "main", base)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateTaskDir(t), "task.json")
	rec, err := CreateTaskRecord(path, a)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := lockTaskRecord(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.close()
	rec.PendingIntent = &PublishIntent{Phase: IntentRefWrite, ParentCommit: base, CommitSHA: commit, TreeSHA: tree, PatchSHA256: strings.Repeat("d", 64)}
	if err := lock.save(rec); err != nil {
		t.Fatal(err)
	}
	st := &syntheticRepoState{
		repoID: 7, fullName: "owner/repo", defaultBranch: "main",
		refs:         map[string]string{"main": base},
		commits:      map[string]syntheticCommit{commit: {sha: commit, tree: tree, parents: []string{base}}},
		prs:          make(map[int64]pullRequestResponse),
		activeTokens: map[string]bool{token: true},
	}
	api := newGitHubAPI()
	var commitReads, refReads, draftReads int
	api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
		switch req.Method + " " + req.URL.Path {
		case "GET " + repo + "/git/commits/" + commit:
			commitReads++
			if commitReads == 1 {
				return jsonReply(404, `{}`), nil
			}
		case "GET " + repo + "/git/ref/heads/" + branch:
			refReads++
			if refReads == 1 {
				return jsonReply(404, `{}`), nil
			}
		case "POST " + repo + "/pulls":
			reply, err := st.handleRequest(t, nil, req)
			if err != nil || reply.StatusCode != http.StatusCreated {
				t.Fatalf("fixture failed to create draft: %v", err)
			}
			reply.Body.Close()
			return nil, io.ErrUnexpectedEOF
		case "GET " + repo + "/pulls":
			draftReads++
			if draftReads == 1 {
				return jsonReply(200, `[]`), nil
			}
		}
		return st.handleRequest(t, nil, req)
	})
	var branchConfirmed bool
	var receipt int64
	ctx := execution.WithObserver(t.Context(), func(e execution.Event) error {
		if e.Outcome == execution.Failed {
			t.Errorf("unexpected failure evidence: %v", e)
		}
		if e.Stage == execution.Branch && e.Outcome == execution.Passed {
			branchConfirmed = true
		}
		if e.Stage == execution.Draft && e.Outcome == execution.Passed {
			receipt = e.PullRequest
		}
		return nil
	})
	if err := api.awaitCommit(ctx, repo, token, commit, tree, base); err != nil {
		t.Fatal(err)
	}
	verifyRepo := func() error {
		_, err := api.verifyRepository(ctx, repo, token, a.Repository, a.RepositoryID, branch)
		return err
	}
	result, done, err := api.reconcilePending(ctx, repo, token, &rec, lock, verifyRepo, true)
	if err != nil || !done || result != (Result{branch, commit, 1}) || !branchConfirmed || receipt != 1 {
		t.Fatalf("publication did not recover: result=%+v done=%t branch=%t receipt=%d err=%v", result, done, branchConfirmed, receipt, err)
	}
	saved, err := lock.load()
	if err != nil || saved.PendingIntent != nil || saved.LastPublishedCommit != commit || saved.PullRequest != receipt ||
		st.refCreates != 1 || st.prCreates != 1 || commitReads != 2 || refReads < 2 || draftReads != 2 {
		t.Fatalf("recovery did not persist one publication: record=%+v refs=%d drafts=%d err=%v", saved, st.refCreates, st.prCreates, err)
	}
}
