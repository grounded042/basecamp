// Package publish prepares and publishes reviewed patches from the trusted host.
package publish

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/gitinput"
)

type Request struct {
	// Target parameters for -verify-app (preflight) and ValidateTarget.
	// Publishing and reconciliation derive destinations exclusively from TaskRecordPath.
	Repository   string
	RepositoryID int64
	TargetBranch string
	Source       string
	Base         string
	JobID        string

	// Trusted task record and reviewed patch inputs.
	TaskRecordPath string
	PatchFile      string
	PatchSHA256    string

	// GitHub App identity and file-backed RSA signing key store.
	AppID          int64
	InstallationID int64
	KeyDir         string

	VerifyOnly         bool
	RequireCurrentBase bool
	ReconcileOnly      bool
}

type Result struct {
	Branch      string
	Commit      string
	PullRequest int64
}

var (
	repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
	jobIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

func Publish(ctx context.Context, r Request) (Result, error) {
	return newGitHubAPI().publish(ctx, "/usr/bin/git", r)
}

func Reconcile(ctx context.Context, r Request) (Result, error) {
	r.ReconcileOnly = true
	return newGitHubAPI().publish(ctx, "/usr/bin/git", r)
}

// ResolveDefaultBranch queries GitHub repository metadata using a short-lived
// single-repository installation token, validates repository identity, revokes
// the token, and returns the repository's current default branch.
func ResolveDefaultBranch(ctx context.Context, r Request) (string, error) {
	return newGitHubAPI().resolveDefaultBranch(ctx, r)
}

// ValidateTarget rejects an incomplete publishing target before worker admission.
func ValidateTarget(r Request) error {
	if !repositoryPattern.MatchString(r.Repository) ||
		r.AppID <= 0 || r.InstallationID <= 0 || r.RepositoryID <= 0 {
		return errors.New("expected valid GitHub repository, App, and installation identities")
	}
	if r.TargetBranch != "" {
		if err := ValidateBranchName(r.TargetBranch); err != nil {
			return err
		}
	}
	return nil
}

func (g githubAPI) publish(ctx context.Context, git string, r Request) (_ Result, err error) {
	if r.VerifyOnly && r.ReconcileOnly {
		return Result{}, errors.New("cannot combine App verification and reconciliation")
	}
	if r.AppID <= 0 || r.InstallationID <= 0 {
		return Result{}, errors.New("expected valid GitHub App and installation IDs")
	}
	if !filepath.IsAbs(r.KeyDir) {
		return Result{}, errors.New("select an absolute GitHub App key store directory with -app-key-dir")
	}
	if r.VerifyOnly {
		return g.verifyOnly(ctx, git, r)
	}
	if r.TaskRecordPath == "" {
		return Result{}, errors.New("publishing requires an absolute trusted task record path")
	}
	if r.Repository != "" || r.RepositoryID != 0 || r.TargetBranch != "" || r.Base != "" || r.JobID != "" {
		return Result{}, errors.New("publishing destination must come exclusively from the trusted task record")
	}
	// Serialize publishing and reconciliation per task across the entire
	// transaction (trusted state read, remote validation, intent persistence,
	// remote mutations, and outcome recording).
	taskLock, err := lockTaskRecord(ctx, r.TaskRecordPath)
	if err != nil {
		return Result{}, err
	}
	defer func() { err = errors.Join(err, taskLock.close()) }()

	rec, err := taskLock.load()
	if err != nil {
		return Result{}, err
	}
	a := rec.Assignment
	var prepared preparedPatch
	var parentCommit string
	if r.ReconcileOnly {
		if r.Source != "" || r.PatchFile != "" || r.PatchSHA256 != "" {
			return Result{}, errors.New("reconciliation does not accept source or patch arguments")
		}
	} else {
		if rec.PendingIntent != nil {
			if r.PatchSHA256 != rec.PendingIntent.PatchSHA256 {
				return Result{}, errors.New("task has an unresolved publishing intent; reconcile before publishing a different patch")
			}
			parentCommit = rec.PendingIntent.ParentCommit
		} else {
			if len(rec.PublishedCommits) >= maxPublishedCommits {
				return Result{}, errors.New("task reached the maximum published commit count")
			}
			parentCommit = rec.ExpectedParentCommit()
		}
		if err := execution.Mark(ctx, execution.PublisherPatch, execution.Started); err != nil {
			return Result{}, err
		}
		if !filepath.IsAbs(r.Source) || !filepath.IsAbs(r.PatchFile) {
			return Result{}, execution.Finish(ctx, execution.PublisherPatch, execution.PatchRejected, errors.New("expected absolute source and patch paths"))
		}
		patch, err := readRegular(r.PatchFile, diskio.MaxPatch, false)
		if err != nil {
			return Result{}, execution.Finish(ctx, execution.PublisherPatch, execution.PatchRejected, errors.New("could not read a bounded, regular patch artifact"))
		}
		prepared, err = preparePatch(ctx, git, r.Source, parentCommit, patch, r.PatchSHA256)
		if err == nil && rec.PendingIntent != nil && prepared.resultTree != rec.PendingIntent.TreeSHA {
			err = errors.New("patch tree does not match the recorded pending publishing intent")
		}
		if err := execution.Finish(ctx, execution.PublisherPatch, execution.PatchRejected, err); err != nil {
			return Result{}, err
		}
	}

	token, revokeToken, err := g.authenticate(ctx, r, a.Repository, a.RepositoryID)
	if revokeToken != nil {
		defer func() { err = errors.Join(err, revokeToken()) }()
	}
	if err != nil {
		return Result{}, err
	}

	repo := "/repos/" + a.Repository
	verifyRepo := func() (repoMetadata, error) {
		if a.PublishBranch != publishBranchPrefix+a.TaskID || a.PublishBranch == a.TargetBranch {
			return repoMetadata{}, errors.New("refusing to write outside the task's Basecamp-generated branch")
		}
		return g.verifyRepository(ctx, repo, token, a.Repository, a.RepositoryID, a.PublishBranch)
	}

	if err := githubCheck(ctx, execution.Base, execution.BaseFailed, func() error {
		if _, err := verifyRepo(); err != nil {
			return err
		}
		if err := g.verifyTargetBranchExists(ctx, repo, token, a.TargetBranch); err != nil {
			return err
		}
		expectedStartTree := ""
		if !r.ReconcileOnly && parentCommit == a.StartCommit {
			expectedStartTree = prepared.baseTree
		}
		if err := g.verifyCommit(ctx, repo, token, a.StartCommit, expectedStartTree, ""); err != nil {
			return err
		}
		if rec.LastPublishedCommit != "" {
			if err := g.verifyAncestry(ctx, repo, token, a.StartCommit, rec.PublishedCommits); err != nil {
				return err
			}
			if !r.ReconcileOnly && parentCommit != a.StartCommit {
				if err := g.verifyCommit(ctx, repo, token, parentCommit, prepared.baseTree, ""); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		return Result{}, err
	}

	if rec.PendingIntent != nil {
		res, completed, recErr := g.reconcilePending(ctx, repo, token, &rec, taskLock, verifyRepo)
		if recErr != nil {
			return res, recErr
		}
		if completed || r.ReconcileOnly {
			return res, nil
		}
	} else if r.ReconcileOnly {
		return g.verifyCleanState(ctx, repo, token, rec)
	}

	isUpdate := rec.LastPublishedCommit != ""
	if err := g.checkRemoteBranchPrecondition(ctx, repo, token, a.PublishBranch, rec.LastPublishedCommit); err != nil {
		return Result{}, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
	}
	if isUpdate {
		if rec.PullRequest <= 0 {
			return Result{}, githubFinish(ctx, execution.Draft, execution.DraftFailed,
				errors.New("existing task branch has no recorded draft pull request"))
		}
		if err := g.verifyExistingDraftPR(ctx, repo, token, a, rec.LastPublishedCommit, rec.PullRequest); err != nil {
			return Result{}, githubFinish(ctx, execution.Draft, execution.DraftFailed, err)
		}
	}

	var commit string
	if err := githubCheck(ctx, execution.Commit, execution.CommitFailed, func() error {
		var err error
		commit, err = g.createCommit(ctx, repo, token, a.TaskID, parentCommit, prepared)
		if err == nil && (commit == parentCommit || commit == a.StartCommit) {
			return errors.New("GitHub returned a commit that does not advance the task branch")
		}
		return err
	}); err != nil {
		return Result{}, err
	}

	// Persist trusted publishing intent durably before modifying any remote ref.
	rec.PendingIntent = &PublishIntent{
		Phase:        IntentRefWrite,
		ParentCommit: parentCommit,
		TreeSHA:      prepared.resultTree,
		CommitSHA:    commit,
		PatchSHA256:  r.PatchSHA256,
		UpdateRef:    isUpdate,
	}
	if err := taskLock.save(rec); err != nil {
		return Result{}, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
	}

	// Re-verify repository identity, default-branch guard, and existing draft PR right before writing the ref.
	var meta repoMetadata
	if err := githubCheck(ctx, execution.Base, execution.BaseFailed, func() error {
		var err error
		meta, err = verifyRepo()
		return err
	}); err != nil {
		return Result{}, err
	}
	if isUpdate {
		if err := g.verifyExistingDraftPR(ctx, repo, token, a, rec.LastPublishedCommit, rec.PullRequest); err != nil {
			return Result{}, githubFinish(ctx, execution.Draft, execution.DraftFailed, err)
		}
	}

	ref := "refs/heads/" + a.PublishBranch
	var result Result
	if err := githubCheck(ctx, execution.Branch, execution.BranchFailed, func() error {
		if a.PublishBranch != publishBranchPrefix+a.TaskID || a.PublishBranch == a.TargetBranch || a.PublishBranch == meta.DefaultBranch {
			return errors.New("refusing to write to the repository default branch or task target branch")
		}
		if !isUpdate {
			var created gitRef
			if err := g.call(ctx, http.MethodPost, repo+"/git/refs", token, http.StatusCreated,
				map[string]string{"ref": ref, "sha": commit}, &created); err != nil {
				return err
			}
			if !created.matches(ref, commit) {
				return errors.New("GitHub returned an unexpected branch after creation")
			}
		} else {
			if err := g.checkRemoteBranchPrecondition(ctx, repo, token, a.PublishBranch, rec.LastPublishedCommit); err != nil {
				return err
			}
			var updated gitRef
			if err := g.call(ctx, http.MethodPatch, repo+"/git/refs/heads/"+a.PublishBranch, token, http.StatusOK,
				map[string]any{"sha": commit, "force": false}, &updated); err != nil {
				return err
			}
			if !updated.matches(ref, commit) {
				return errors.New("GitHub returned an unexpected branch after update")
			}
		}
		var published gitRef
		if err := g.call(ctx, http.MethodGet, repo+"/git/ref/heads/"+a.PublishBranch, token, http.StatusOK, nil, &published); err != nil {
			return err
		}
		if !published.matches(ref, commit) {
			return errors.New("task branch changed unexpectedly after update")
		}
		result.Branch = a.PublishBranch
		result.Commit = commit
		rec.LastPublishedCommit = commit
		rec.PublishedCommits = append(slices.Clone(rec.PublishedCommits), commit)
		rec.PendingIntent = &PublishIntent{
			Phase:        IntentDraftPR,
			ParentCommit: parentCommit,
			TreeSHA:      prepared.resultTree,
			CommitSHA:    commit,
			PatchSHA256:  r.PatchSHA256,
			UpdateRef:    isUpdate,
		}
		return taskLock.save(rec)
	}); err != nil {
		return result, err
	}

	return g.finalizeDraftPR(ctx, repo, token, &rec, taskLock, verifyRepo, result)
}

func (g githubAPI) resolveDefaultBranch(ctx context.Context, r Request) (_ string, err error) {
	if err := ValidateTarget(r); err != nil {
		return "", err
	}
	if !filepath.IsAbs(r.KeyDir) {
		return "", errors.New("select an absolute GitHub App key store directory with -app-key-dir")
	}
	if r.TaskRecordPath != "" || r.TargetBranch != "" || r.Source != "" || r.Base != "" || r.JobID != "" ||
		r.PatchFile != "" || r.PatchSHA256 != "" || r.VerifyOnly || r.ReconcileOnly {
		return "", errors.New("default branch resolution accepts only repository, App, installation, and key store arguments")
	}
	token, revokeToken, err := g.authenticate(ctx, r, r.Repository, r.RepositoryID)
	if revokeToken != nil {
		defer func() { err = errors.Join(err, revokeToken()) }()
	}
	if err != nil {
		return "", err
	}
	var meta repoMetadata
	if err := githubCheck(ctx, execution.AppScope, execution.ScopeFailed, func() error {
		var err error
		meta, err = g.verifyRepository(ctx, "/repos/"+r.Repository, token, r.Repository, r.RepositoryID, "")
		return err
	}); err != nil {
		return "", err
	}
	return meta.DefaultBranch, nil
}

func (g githubAPI) verifyOnly(ctx context.Context, git string, r Request) (_ Result, err error) {
	if err := ValidateTarget(r); err != nil {
		return Result{}, err
	}
	if r.TaskRecordPath != "" || r.JobID != "" || r.PatchFile != "" || r.PatchSHA256 != "" ||
		((r.Source != "" || r.Base != "") && (!filepath.IsAbs(r.Source) || gitinput.ObjectFormat(r.Base) != "sha1")) {
		return Result{}, errors.New("App verification accepts an optional absolute source and pinned base, with no task record, job, or patch")
	}
	token, revokeToken, err := g.authenticate(ctx, r, r.Repository, r.RepositoryID)
	if revokeToken != nil {
		defer func() { err = errors.Join(err, revokeToken()) }()
	}
	if err != nil {
		return Result{}, err
	}
	repo := "/repos/" + r.Repository
	var meta repoMetadata
	if err := githubCheck(ctx, execution.AppScope, execution.ScopeFailed, func() error {
		var err error
		meta, err = g.verifyRepository(ctx, repo, token, r.Repository, r.RepositoryID, "")
		return err
	}); err != nil {
		return Result{}, err
	}
	targetBranch := r.TargetBranch
	if targetBranch == "" {
		targetBranch = meta.DefaultBranch
	}
	if r.Base != "" {
		if err := githubCheck(ctx, execution.Base, execution.BaseFailed, func() error {
			out, err := gitinput.Command(ctx, git, r.Source, "rev-parse", "--verify", r.Base+"^{tree}").Output()
			baseTree := strings.TrimSpace(string(out))
			if err != nil || gitinput.ObjectFormat(baseTree) != "sha1" {
				return errors.New("pinned local base tree is unavailable")
			}
			head, err := g.targetBranchHead(ctx, repo, token, targetBranch)
			if err != nil {
				return err
			}
			if r.RequireCurrentBase && head != r.Base {
				return errors.New("approved local mirror is behind the GitHub target branch and the public fetch did not succeed")
			}
			return g.verifyCommit(ctx, repo, token, r.Base, baseTree, "")
		}); err != nil {
			return Result{}, err
		}
	}
	return Result{}, nil
}

func (g githubAPI) authenticate(ctx context.Context, r Request, repository string, repositoryID int64) (string, func() error, error) {
	var jwt string
	if err := githubCheck(ctx, execution.AppSigning, execution.SigningFailed, func() error {
		var err error
		jwt, err = appJWT(ctx, r, time.Now())
		return err
	}); err != nil {
		return "", nil, err
	}
	repo := "/repos/" + repository
	if err := githubCheck(ctx, execution.AppScope, execution.ScopeFailed, func() error {
		return g.verifyApp(ctx, r.AppID, r.InstallationID, repo, jwt)
	}); err != nil {
		return "", nil, err
	}
	if err := execution.Mark(ctx, execution.AppScope, execution.Started); err != nil {
		return "", nil, err
	}
	token, tokenErr := g.installationToken(ctx, r.InstallationID, repositoryID, repository, jwt)
	var revoke func() error
	if token != "" {
		revoke = func() error {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			// Always attempt revocation, even if the parent's evidence stream failed.
			_ = execution.Mark(cleanup, execution.TokenCleanup, execution.Started)
			if err := g.call(cleanup, http.MethodDelete, tokenRevokePath, token, http.StatusNoContent, nil, nil); err != nil {
				return githubFinish(cleanup, execution.TokenCleanup, execution.TokenRevocationFailed,
					fmt.Errorf("GitHub installation token revocation request failed: %w", err))
			}
			err := g.verifyTokenRevocation(cleanup, token)
			if err != nil {
				err = fmt.Errorf("could not confirm GitHub installation token revocation: %w", err)
			}
			return githubFinish(cleanup, execution.TokenCleanup, execution.TokenVerificationFailed, err)
		}
	}
	if err := githubFinish(ctx, execution.AppScope, execution.ScopeFailed, tokenErr); err != nil {
		return "", revoke, err
	}
	return token, revoke, nil
}

func (g githubAPI) reconcilePending(
	ctx context.Context,
	repo, token string,
	rec *TaskRecord,
	taskLock *taskRecordLock,
	verifyRepo func() (repoMetadata, error),
) (Result, bool, error) {
	intent := rec.PendingIntent
	a := rec.Assignment
	ref := "refs/heads/" + a.PublishBranch
	res := Result{
		Commit:      rec.LastPublishedCommit,
		PullRequest: rec.PullRequest,
	}
	if rec.LastPublishedCommit != "" {
		res.Branch = a.PublishBranch
	}

	var remoteRef gitRef
	err := g.call(ctx, http.MethodGet, repo+"/git/ref/heads/"+a.PublishBranch, token, http.StatusOK, nil, &remoteRef)
	var status githubStatus
	notFound := errors.As(err, &status) && status.code == http.StatusNotFound

	switch intent.Phase {
	case IntentRefWrite:
		if !intent.UpdateRef && notFound {
			// Initial branch creation never took effect on GitHub; safe to clear intent.
			rec.PendingIntent = nil
			if err := taskLock.save(*rec); err != nil {
				return res, false, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
			}
			return res, false, nil
		}
		if err != nil {
			return res, false, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
		}
		if intent.UpdateRef && remoteRef.matches(ref, intent.ParentCommit) {
			// Fast-forward update never took effect on GitHub; safe to clear intent.
			rec.PendingIntent = nil
			if err := taskLock.save(*rec); err != nil {
				return res, false, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
			}
			return res, false, nil
		}
		if !remoteRef.matches(ref, intent.CommitSHA) {
			return res, false, githubFinish(ctx, execution.Branch, execution.BranchFailed,
				errors.New("remote task branch does not match trusted publishing intent; refusing to adopt unknown commits"))
		}
		// Remote branch matches our exact recorded commit SHA; verify commit contents and ancestry before adopting.
		if err := githubCheck(ctx, execution.Branch, execution.BranchFailed, func() error {
			if err := g.verifyCommit(ctx, repo, token, intent.CommitSHA, intent.TreeSHA, intent.ParentCommit); err != nil {
				return err
			}
			candidateChain := append(slices.Clone(rec.PublishedCommits), intent.CommitSHA)
			if err := g.verifyAncestry(ctx, repo, token, a.StartCommit, candidateChain); err != nil {
				return err
			}
			rec.LastPublishedCommit = intent.CommitSHA
			rec.PublishedCommits = candidateChain
			rec.PendingIntent = &PublishIntent{
				Phase:        IntentDraftPR,
				ParentCommit: intent.ParentCommit,
				TreeSHA:      intent.TreeSHA,
				CommitSHA:    intent.CommitSHA,
				PatchSHA256:  intent.PatchSHA256,
				UpdateRef:    intent.UpdateRef,
			}
			return taskLock.save(*rec)
		}); err != nil {
			return res, false, err
		}
		res.Branch = a.PublishBranch
		res.Commit = intent.CommitSHA
		// Fall through to IntentDraftPR reconciliation.

	case IntentDraftPR:
		if err := githubCheck(ctx, execution.Branch, execution.BranchFailed, func() error {
			if err != nil {
				return err
			}
			if !remoteRef.matches(ref, intent.CommitSHA) {
				return errors.New("remote task branch was modified externally during draft PR reconciliation")
			}
			return nil
		}); err != nil {
			return res, false, err
		}
		res.Branch = a.PublishBranch
		res.Commit = intent.CommitSHA

	default:
		return res, false, githubFinish(ctx, execution.Branch, execution.BranchFailed, errors.New("unknown pending publishing intent phase"))
	}

	// Reconcile draft PR state for the verified committed branch tip.
	if rec.PullRequest == 0 {
		if err := githubCheck(ctx, execution.Base, execution.BaseFailed, func() error {
			_, err := verifyRepo()
			return err
		}); err != nil {
			return res, false, err
		}
		existingPR, found, findErr := g.findExistingDraftPR(ctx, repo, token, a, intent.CommitSHA)
		if findErr != nil {
			return res, false, githubFinish(ctx, execution.Draft, execution.DraftFailed, findErr)
		}
		if found {
			if err := execution.Mark(ctx, execution.Draft, execution.Started); err != nil {
				return res, false, err
			}
			rec.PullRequest = existingPR
			rec.PendingIntent = nil
			if err := taskLock.save(*rec); err != nil {
				return res, false, githubFinish(ctx, execution.Draft, execution.DraftFailed, err)
			}
			res.PullRequest = existingPR
			return res, true, execution.Record(ctx, execution.Event{Stage: execution.Draft, Outcome: execution.Passed, PullRequest: existingPR})
		}
	}
	finalRes, finalErr := g.finalizeDraftPR(ctx, repo, token, rec, taskLock, verifyRepo, res)
	return finalRes, finalErr == nil, finalErr
}

func (g githubAPI) verifyCleanState(ctx context.Context, repo, token string, rec TaskRecord) (Result, error) {
	a := rec.Assignment
	if rec.LastPublishedCommit == "" {
		if err := g.checkRemoteBranchPrecondition(ctx, repo, token, a.PublishBranch, ""); err != nil {
			return Result{}, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
		}
		return Result{}, nil
	}
	if err := g.checkRemoteBranchPrecondition(ctx, repo, token, a.PublishBranch, rec.LastPublishedCommit); err != nil {
		return Result{}, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
	}
	res := Result{Branch: a.PublishBranch, Commit: rec.LastPublishedCommit, PullRequest: rec.PullRequest}
	if rec.PullRequest > 0 {
		if err := g.verifyExistingDraftPR(ctx, repo, token, a, rec.LastPublishedCommit, rec.PullRequest); err != nil {
			return res, githubFinish(ctx, execution.Draft, execution.DraftFailed, err)
		}
	}
	return res, nil
}

func (g githubAPI) finalizeDraftPR(
	ctx context.Context,
	repo, token string,
	rec *TaskRecord,
	taskLock *taskRecordLock,
	verifyRepo func() (repoMetadata, error),
	result Result,
) (Result, error) {
	a := rec.Assignment
	commit := rec.LastPublishedCommit
	if err := githubCheck(ctx, execution.Base, execution.BaseFailed, func() error {
		_, err := verifyRepo()
		return err
	}); err != nil {
		return result, err
	}
	var published gitRef
	if err := g.call(ctx, http.MethodGet, repo+"/git/ref/heads/"+a.PublishBranch, token, http.StatusOK, nil, &published); err != nil {
		return result, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
	}
	if !published.matches("refs/heads/"+a.PublishBranch, commit) {
		return result, githubFinish(ctx, execution.Branch, execution.BranchFailed, errors.New("task branch changed before pull request verification"))
	}
	if err := execution.Mark(ctx, execution.Draft, execution.Started); err != nil {
		return result, err
	}
	var prNumber int64
	if rec.PullRequest == 0 {
		body := map[string]any{
			"title": "Basecamp job " + a.TaskID,
			"body":  "Patch validated against `" + a.StartCommit + "`. Review the changes before merging.",
			"head":  a.PublishBranch,
			"base":  a.TargetBranch,
			"draft": true,
		}
		var pr pullRequestResponse
		if err := g.call(ctx, http.MethodPost, repo+"/pulls", token, http.StatusCreated, body, &pr); err != nil {
			return result, githubFinish(ctx, execution.Draft, execution.DraftFailed, err)
		}
		if !pr.matchesDraft(a, commit, 0) {
			return result, githubFinish(ctx, execution.Draft, execution.DraftFailed, errors.New("GitHub returned an unexpected draft pull request"))
		}
		prNumber = pr.Number
	} else {
		if err := g.verifyExistingDraftPR(ctx, repo, token, a, commit, rec.PullRequest); err != nil {
			return result, githubFinish(ctx, execution.Draft, execution.DraftFailed, err)
		}
		prNumber = rec.PullRequest
	}
	rec.PullRequest = prNumber
	rec.PendingIntent = nil
	if err := taskLock.save(*rec); err != nil {
		return result, githubFinish(ctx, execution.Draft, execution.DraftFailed, err)
	}
	result.PullRequest = prNumber
	return result, execution.Record(ctx, execution.Event{Stage: execution.Draft, Outcome: execution.Passed, PullRequest: prNumber})
}

type pullRequestRepo struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
}

type pullRequestResponse struct {
	Number   int64   `json:"number"`
	State    string  `json:"state"`
	Draft    bool    `json:"draft"`
	Merged   bool    `json:"merged"`
	MergedAt *string `json:"merged_at"`
	Head     struct {
		Ref  string           `json:"ref"`
		SHA  string           `json:"sha"`
		Repo *pullRequestRepo `json:"repo"`
	} `json:"head"`
	Base struct {
		Ref  string           `json:"ref"`
		SHA  string           `json:"sha"`
		Repo *pullRequestRepo `json:"repo"`
	} `json:"base"`
}

func (pr pullRequestResponse) matchesDraft(a TaskAssignment, commit string, wantNumber int64) bool {
	if pr.Number <= 0 || pr.State != "open" || !pr.Draft || pr.Merged || (pr.MergedAt != nil && *pr.MergedAt != "") {
		return false
	}
	if wantNumber > 0 && pr.Number != wantNumber {
		return false
	}
	if pr.Head.Ref != a.PublishBranch || pr.Head.SHA != commit ||
		pr.Base.Ref != a.TargetBranch || gitinput.ObjectFormat(pr.Base.SHA) != "sha1" {
		return false
	}
	if pr.Head.Repo == nil || pr.Head.Repo.ID != a.RepositoryID || pr.Head.Repo.FullName != a.Repository {
		return false
	}
	if pr.Base.Repo == nil || pr.Base.Repo.ID != a.RepositoryID || pr.Base.Repo.FullName != a.Repository {
		return false
	}
	return true
}

func (g githubAPI) verifyExistingDraftPR(ctx context.Context, repo, token string, a TaskAssignment, commit string, number int64) error {
	var pr pullRequestResponse
	if err := g.call(ctx, http.MethodGet, fmt.Sprintf("%s/pulls/%d", repo, number), token, http.StatusOK, nil, &pr); err != nil {
		return err
	}
	if !pr.matchesDraft(a, commit, number) {
		return errors.New("existing draft pull request does not match trusted task state")
	}
	return nil
}

func (g githubAPI) findExistingDraftPR(ctx context.Context, repo, token string, a TaskAssignment, commit string) (int64, bool, error) {
	owner, _, _ := strings.Cut(a.Repository, "/")
	query := url.Values{}
	query.Set("state", "all")
	query.Set("head", owner+":"+a.PublishBranch)
	query.Set("per_page", "10")
	var prs []pullRequestResponse
	if err := g.call(ctx, http.MethodGet, repo+"/pulls?"+query.Encode(), token, http.StatusOK, nil, &prs); err != nil {
		return 0, false, err
	}
	if len(prs) == 0 {
		return 0, false, nil
	}
	if len(prs) != 1 || !prs[0].matchesDraft(a, commit, 0) {
		return 0, false, errors.New("unexpected existing pull request state during reconciliation")
	}
	return prs[0].Number, true, nil
}

func githubCheck(ctx context.Context, stage execution.Stage, reason execution.Reason, fn func() error) error {
	if err := execution.Mark(ctx, stage, execution.Started); err != nil {
		return err
	}
	return githubFinish(ctx, stage, reason, fn())
}

func githubFinish(ctx context.Context, stage execution.Stage, reason execution.Reason, err error) error {
	if err == nil {
		return execution.Mark(ctx, stage, execution.Passed)
	}
	e := execution.Failure(stage, reason, err)
	if stage == execution.TokenCleanup {
		// Keep the cleanup phase visible even when its independent deadline expires.
		e.Reason = reason
	}
	var status githubStatus
	if errors.As(err, &status) {
		e.HTTPStatus = status.code
	}
	return errors.Join(err, execution.Record(ctx, e))
}

type gitRef struct {
	Ref    string `json:"ref"`
	Object struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
	} `json:"object"`
}

func (r gitRef) matches(ref, sha string) bool {
	return r.Ref == ref && r.Object.Type == "commit" && r.Object.SHA == sha
}

type gitCommit struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
	Parents []struct {
		SHA string `json:"sha"`
	} `json:"parents"`
}

func (g githubAPI) verifyTargetBranchExists(ctx context.Context, repo, token, targetBranch string) error {
	_, err := g.targetBranchHead(ctx, repo, token, targetBranch)
	return err
}

func (g githubAPI) targetBranchHead(ctx context.Context, repo, token, targetBranch string) (string, error) {
	var head gitRef
	if err := g.call(ctx, http.MethodGet, repo+"/git/ref/heads/"+targetBranch, token, http.StatusOK, nil, &head); err != nil {
		return "", err
	}
	if head.Ref != "refs/heads/"+targetBranch || head.Object.Type != "commit" || gitinput.ObjectFormat(head.Object.SHA) != "sha1" {
		return "", errors.New("GitHub target branch reference is invalid")
	}
	return head.Object.SHA, nil
}

func (g githubAPI) verifyCommit(ctx context.Context, repo, token, sha, wantTree, wantParent string) error {
	var commit gitCommit
	if err := g.call(ctx, http.MethodGet, repo+"/git/commits/"+sha, token, http.StatusOK, nil, &commit); err != nil {
		return err
	}
	if commit.SHA != sha {
		return errors.New("GitHub returned a mismatched commit hash")
	}
	if wantTree != "" && commit.Tree.SHA != wantTree {
		return errors.New("local commit tree does not match the GitHub commit")
	}
	if wantParent != "" {
		if len(commit.Parents) != 1 || commit.Parents[0].SHA != wantParent {
			return errors.New("GitHub commit parent does not match trusted task history")
		}
	}
	return nil
}

func (g githubAPI) verifyAncestry(ctx context.Context, repo, token, startCommit string, chain []string) error {
	if len(chain) == 0 || len(chain) > maxPublishedCommits {
		return errors.New("invalid task commit chain for ancestry verification")
	}
	expectedParent := startCommit
	for _, sha := range chain {
		if err := g.verifyCommit(ctx, repo, token, sha, "", expectedParent); err != nil {
			return fmt.Errorf("verify task ancestry against starting commit: %w", err)
		}
		expectedParent = sha
	}
	return nil
}

func (g githubAPI) checkRemoteBranchPrecondition(ctx context.Context, repo, token, branch, expectedSHA string) error {
	var existing gitRef
	err := g.call(ctx, http.MethodGet, repo+"/git/ref/heads/"+branch, token, http.StatusOK, nil, &existing)
	var status githubStatus
	if expectedSHA == "" {
		if err == nil {
			return errors.New("the task publishing branch already exists unexpectedly")
		}
		if !errors.As(err, &status) || status.code != http.StatusNotFound {
			return err
		}
		return nil
	}
	if err != nil {
		if errors.As(err, &status) && status.code == http.StatusNotFound {
			return errors.New("the task publishing branch is missing on GitHub")
		}
		return err
	}
	if !existing.matches("refs/heads/"+branch, expectedSHA) {
		return errors.New("the task publishing branch was modified externally")
	}
	return nil
}

func (g githubAPI) createCommit(ctx context.Context, repo, token, taskID, parent string, p preparedPatch) (string, error) {
	entries := make([]map[string]any, len(p.entries))
	for i, entry := range p.entries {
		entries[i] = entry.apiEntry()
	}
	var tree struct {
		SHA string `json:"sha"`
	}
	if err := g.call(ctx, http.MethodPost, repo+"/git/trees", token, http.StatusCreated,
		map[string]any{"base_tree": p.baseTree, "tree": entries}, &tree); err != nil {
		return "", err
	}
	if tree.SHA != p.resultTree {
		return "", errors.New("GitHub created a tree that differs from the verified patch")
	}
	var commit gitCommit
	if err := g.call(ctx, http.MethodPost, repo+"/git/commits", token, http.StatusCreated, map[string]any{
		"message": "chore(basecamp): publish approved job " + taskID,
		"tree":    tree.SHA,
		"parents": []string{parent},
	}, &commit); err != nil {
		return "", err
	}
	if gitinput.ObjectFormat(commit.SHA) != "sha1" || commit.Tree.SHA != tree.SHA ||
		len(commit.Parents) != 1 || commit.Parents[0].SHA != parent {
		return "", fmt.Errorf("GitHub returned an unexpected commit for job %s", taskID)
	}
	return commit.SHA, nil
}
