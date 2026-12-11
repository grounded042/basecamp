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
	"strings"
	"time"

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

	// Optional descriptive text from the existing engineering turn.
	AgentSummary string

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

// ResolvePublicRepository discovers a public repository by name and verifies
// it through the existing selected GitHub App installation.
func ResolvePublicRepository(ctx context.Context, r Request) (RepositoryIdentity, error) {
	return newGitHubAPI().resolvePublicRepository(ctx, r)
}

func (g githubAPI) resolvePublicRepository(ctx context.Context, r Request) (_ RepositoryIdentity, err error) {
	if !repositoryPattern.MatchString(r.Repository) || r.AppID <= 0 || r.InstallationID <= 0 || !filepath.IsAbs(r.KeyDir) {
		return RepositoryIdentity{}, errors.New("expected a GitHub owner/repository, App ID, installation ID and absolute key store path")
	}
	var discovered repoMetadata
	if err := g.call(ctx, http.MethodGet, "/repos/"+r.Repository, "", http.StatusOK, nil, &discovered); err != nil {
		return RepositoryIdentity{}, fmt.Errorf("look up public GitHub repository: %w", err)
	}
	if discovered.ID <= 0 || !repositoryPattern.MatchString(discovered.FullName) ||
		!strings.EqualFold(discovered.FullName, r.Repository) {
		return RepositoryIdentity{}, errors.New("GitHub repository identity does not match the requested owner/repository")
	}
	if discovered.Private == nil || *discovered.Private {
		return RepositoryIdentity{}, errors.New("repository enrollment without a local source requires a public GitHub repository")
	}

	token, revokeToken, err := g.authenticate(ctx, r, discovered.FullName, discovered.ID)
	if revokeToken != nil {
		defer func() { err = errors.Join(err, revokeToken()) }()
	}
	if err != nil {
		return RepositoryIdentity{}, err
	}
	repo := "/repos/" + discovered.FullName
	verified, err := g.verifyRepository(ctx, repo, token, discovered.FullName, discovered.ID, "")
	if err != nil {
		return RepositoryIdentity{}, err
	}
	if verified.Private == nil || *verified.Private {
		return RepositoryIdentity{}, errors.New("repository enrollment without a local source requires a public GitHub repository")
	}
	if _, err := g.targetBranchHead(ctx, repo, token, verified.DefaultBranch); err != nil {
		return RepositoryIdentity{}, err
	}
	return verified.RepositoryIdentity, nil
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
		if r.Source != "" || r.PatchFile != "" || r.PatchSHA256 != "" || r.AgentSummary != "" {
			return Result{}, errors.New("reconciliation does not accept source, patch, or agent summary arguments")
		}
	} else {
		if rec.PendingIntent != nil {
			if r.PatchSHA256 != rec.PendingIntent.PatchSHA256 {
				return Result{}, errors.New("task has an unresolved publishing intent; reconcile before publishing a different patch")
			}
			parentCommit = rec.PendingIntent.ParentCommit
		} else {
			parentCommit = rec.ExpectedParentCommit()
		}
		if err := execution.Mark(ctx, execution.PublisherPatch, execution.Started); err != nil {
			return Result{}, err
		}
		if !filepath.IsAbs(r.Source) || !filepath.IsAbs(r.PatchFile) {
			return Result{}, execution.Finish(ctx, execution.PublisherPatch, execution.PatchRejected, errors.New("expected absolute source and patch paths"))
		}
		patch, err := OpenPatch(r.PatchFile)
		if err != nil {
			return Result{}, execution.Finish(ctx, execution.PublisherPatch, execution.PatchRejected, err)
		}
		prepared, err = preparePatch(ctx, git, r.Source, parentCommit, patch, r.PatchSHA256, nil)
		patch.Close()
		defer prepared.close()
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
	verifyRepo := func() error {
		if a.PublishBranch != publishBranchPrefix+a.TaskID || a.PublishBranch == a.TargetBranch {
			return errors.New("refusing to write outside the task's Basecamp-generated branch")
		}
		_, err := g.verifyRepository(ctx, repo, token, a.Repository, a.RepositoryID, a.PublishBranch)
		return err
	}

	if err := githubCheck(ctx, execution.Base, execution.BaseFailed, func() error {
		if err := verifyRepo(); err != nil {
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
			chain := rec.PublishedCommits
			if rec.PendingIntent != nil && rec.PendingIntent.Phase == IntentDraftPR {
				// Reconciliation verifies the pending tip's tree and parent together.
				chain = chain[:len(chain)-1]
			}
			if len(chain) > 0 {
				if err := g.verifyAncestry(ctx, repo, token, a.StartCommit, chain); err != nil {
					return err
				}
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
		res, completed, recErr := g.reconcilePending(ctx, repo, token, &rec, taskLock, verifyRepo, false)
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
		commit, err = g.createCommit(ctx, repo, token, a, parentCommit, prepared)
		if err != nil {
			return err
		}
		if commit == parentCommit || commit == a.StartCommit {
			return publicationError{execution.PublishConflict, errors.New("GitHub returned a commit that does not advance the task branch")}
		}
		return g.awaitCommit(ctx, repo, token, commit, prepared.resultTree, parentCommit)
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
	if !isUpdate && r.AgentSummary != "" {
		setDraftMetadata(&rec, execution.RedactAgentText(ctx, r.AgentSummary, token))
	}
	if _, err := marshalTaskRecord(rec.withConfirmedRef()); err != nil {
		return Result{}, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
	}
	if err := taskLock.save(rec); err != nil {
		return Result{}, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
	}

	result, _, err := g.reconcilePending(ctx, repo, token, &rec, taskLock, verifyRepo, true)
	return result, err
}

func (g githubAPI) resolveDefaultBranch(ctx context.Context, r Request) (_ string, err error) {
	if err := ValidateTarget(r); err != nil {
		return "", err
	}
	if !filepath.IsAbs(r.KeyDir) {
		return "", errors.New("select an absolute GitHub App key store directory with -app-key-dir")
	}
	if r.TaskRecordPath != "" || r.TargetBranch != "" || r.Source != "" || r.Base != "" || r.JobID != "" ||
		r.PatchFile != "" || r.PatchSHA256 != "" || r.AgentSummary != "" || r.VerifyOnly || r.ReconcileOnly {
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
	if r.TaskRecordPath != "" || r.JobID != "" || r.PatchFile != "" || r.PatchSHA256 != "" || r.AgentSummary != "" ||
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

// reconcilePending uses the same verification and receipt path after a live ref
// write and when resuming an interrupted invocation. A live write is never
// replayed just because a read cannot yet see it.
func (g githubAPI) reconcilePending(
	ctx context.Context,
	repo, token string,
	rec *TaskRecord,
	taskLock *taskRecordLock,
	verifyRepo func() error,
	writeRef bool,
) (Result, bool, error) {
	intent := *rec.PendingIntent
	a := rec.Assignment
	var result Result
	if rec.LastPublishedCommit != "" {
		result = Result{Branch: a.PublishBranch, Commit: rec.LastPublishedCommit, PullRequest: rec.PullRequest}
	}

	var mutationErr error
	if writeRef {
		if err := githubCheck(ctx, execution.Base, execution.BaseFailed, verifyRepo); err != nil {
			return result, false, err
		}
		if intent.UpdateRef {
			if err := g.verifyExistingDraftPR(ctx, repo, token, a, intent.ParentCommit, rec.PullRequest); err != nil {
				return result, false, githubFinish(ctx, execution.Draft, execution.DraftFailed, err)
			}
			if err := g.checkRemoteBranchPrecondition(ctx, repo, token, a.PublishBranch, intent.ParentCommit); err != nil {
				return result, false, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
			}
		}
	}
	if err := execution.Mark(ctx, execution.Branch, execution.Started); err != nil {
		return result, false, err
	}
	if writeRef {
		mutationErr = g.writeTaskRef(ctx, repo, token, a, intent)
		if mutationErr != nil {
			if !canReconcileMutation(ctx, mutationErr) {
				return result, false, githubFinish(ctx, execution.Branch, execution.BranchFailed, mutationErr)
			}
			execution.Detail(ctx, "Reconciling GitHub ref mutation", mutationErr.Error())
		}
	}
	if err := g.awaitTaskRef(ctx, repo, token, a, intent); err != nil {
		if !writeRef && intent.Phase == IntentRefWrite && errors.Is(err, errRefUnchanged) && ctx.Err() == nil {
			// An explicit resume can clear an unapplied ref intent after checking
			// for propagation. A write attempted here must keep its intent.
			rec.PendingIntent = nil
			if err := taskLock.save(*rec); err != nil {
				return result, false, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
			}
			return result, false, nil
		}
		return result, false, githubFinish(ctx, execution.Branch, execution.BranchFailed, errors.Join(err, mutationErr))
	}
	if !writeRef {
		// The earlier history was checked against the starting commit. Verify
		// the exact pending tip to complete the chain and check its tree.
		if err := g.awaitCommit(ctx, repo, token, intent.CommitSHA, intent.TreeSHA, intent.ParentCommit); err != nil {
			return result, false, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
		}
	}
	if intent.Phase == IntentRefWrite {
		*rec = rec.withConfirmedRef()
		if err := taskLock.save(*rec); err != nil {
			return result, false, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
		}
	}
	result.Branch, result.Commit = a.PublishBranch, intent.CommitSHA
	if err := execution.Mark(ctx, execution.Branch, execution.Passed); err != nil {
		return result, false, err
	}
	result, err := g.finalizeDraftPR(ctx, repo, token, rec, taskLock, verifyRepo, result, !writeRef)
	return result, err == nil, err
}

func (g githubAPI) writeTaskRef(ctx context.Context, repo, token string, a TaskAssignment, intent PublishIntent) error {
	ref := "refs/heads/" + a.PublishBranch
	method, path, expected := http.MethodPost, repo+"/git/refs", http.StatusCreated
	body := map[string]any{"ref": ref, "sha": intent.CommitSHA}
	if intent.UpdateRef {
		method, path, expected = http.MethodPatch, repo+"/git/refs/heads/"+a.PublishBranch, http.StatusOK
		body = map[string]any{"sha": intent.CommitSHA, "force": false}
	}
	var ack gitRef
	if err := g.call(ctx, method, path, token, expected, body, &ack); err != nil {
		return publicationError{execution.RefWriteFailed, err}
	}
	if !ack.matches(ref, intent.CommitSHA) {
		return publicationError{execution.PublishConflict, fmt.Errorf("GitHub %s %s acknowledged an unexpected ref or commit", method, path)}
	}
	return nil
}

func (g githubAPI) awaitTaskRef(ctx context.Context, repo, token string, a TaskAssignment, intent PublishIntent) error {
	path := repo + "/git/ref/heads/" + a.PublishBranch
	ref := "refs/heads/" + a.PublishBranch
	return awaitPublication(ctx, "verify task ref GET "+path, func(ctx context.Context) error {
		var remote gitRef
		if err := g.call(ctx, http.MethodGet, path, token, http.StatusOK, nil, &remote); err != nil {
			if !intent.UpdateRef && hasStatus(err, http.StatusNotFound) {
				return fmt.Errorf("%w: %w", errRefUnchanged, err)
			}
			return err
		}
		if remote.matches(ref, intent.CommitSHA) {
			return nil
		}
		if intent.UpdateRef && remote.matches(ref, intent.ParentCommit) {
			return errRefUnchanged
		}
		return publicationError{execution.PublishConflict, errors.New("remote task branch does not match trusted publishing intent; refusing to adopt unknown commits")}
	})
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
	verifyRepo func() error,
	result Result,
	resume bool,
) (Result, error) {
	a := rec.Assignment
	intent := *rec.PendingIntent
	commit := intent.CommitSHA
	if err := execution.Mark(ctx, execution.Draft, execution.Started); err != nil {
		return result, err
	}
	prNumber := rec.PullRequest
	if prNumber == 0 && resume {
		number, err := g.awaitDraftPR(ctx, repo, token, a, commit)
		// An explicit resume can proceed after the list confirms no PR.
		if err != nil && !errors.Is(err, errDraftNotVisible) {
			return result, githubFinish(ctx, execution.Draft, execution.DraftFailed, err)
		}
		prNumber = number
	}
	if err := githubCheck(ctx, execution.Base, execution.BaseFailed, verifyRepo); err != nil {
		return result, err
	}
	if err := g.awaitTaskRef(ctx, repo, token, a, intent); err != nil {
		return result, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
	}
	var err error
	switch {
	case rec.PullRequest > 0:
		err = awaitPublication(ctx, fmt.Sprintf("verify draft GET %s/pulls/%d", repo, prNumber), func(ctx context.Context) error {
			pr, err := g.getDraftPR(ctx, repo, token, prNumber)
			if err != nil || pr.matchesDraft(a, commit, prNumber) {
				return err
			}
			if pr.matchesDraft(a, intent.ParentCommit, prNumber) {
				return errDraftNotVisible
			}
			return publicationError{execution.PublishConflict, errors.New("existing draft pull request does not match trusted task state")}
		})
	case prNumber == 0:
		prNumber, err = g.createDraftPR(ctx, repo, token, a, intent)
		if canReconcileMutation(ctx, err) {
			mutationErr := err
			execution.Detail(ctx, "Reconciling GitHub draft creation", mutationErr.Error())
			prNumber, err = g.awaitDraftPR(ctx, repo, token, a, commit)
			if err != nil {
				err = errors.Join(err, mutationErr)
			} else if err := g.awaitTaskRef(ctx, repo, token, a, intent); err != nil {
				return result, githubFinish(ctx, execution.Branch, execution.BranchFailed, err)
			}
		}
	}
	if err != nil {
		return result, githubFinish(ctx, execution.Draft, execution.DraftFailed, err)
	}
	rec.PullRequest = prNumber
	rec.PendingIntent = nil
	if err := taskLock.save(*rec); err != nil {
		return result, githubFinish(ctx, execution.Draft, execution.DraftFailed, err)
	}
	result.PullRequest = prNumber
	return result, execution.Record(ctx, execution.Event{Stage: execution.Draft, Outcome: execution.Passed, PullRequest: prNumber})
}

func (g githubAPI) createDraftPR(ctx context.Context, repo, token string, a TaskAssignment, intent PublishIntent) (int64, error) {
	body := map[string]any{
		"title": intent.Metadata.title(a),
		"body":  intent.Metadata.body(a),
		"head":  a.PublishBranch,
		"base":  a.TargetBranch,
		"draft": true,
	}
	var pr pullRequestResponse
	if err := g.call(ctx, http.MethodPost, repo+"/pulls", token, http.StatusCreated, body, &pr); err != nil {
		return 0, publicationError{execution.DraftWriteFailed, err}
	}
	if !pr.matchesDraft(a, intent.CommitSHA, 0) {
		return 0, publicationError{execution.PublishConflict, errors.New("GitHub POST /pulls acknowledged an unexpected draft pull request")}
	}
	return pr.Number, nil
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
	pr, err := g.getDraftPR(ctx, repo, token, number)
	if err != nil {
		return publicationError{execution.PublishVerifyFailed, err}
	}
	if !pr.matchesDraft(a, commit, number) {
		return publicationError{execution.PublishConflict, fmt.Errorf("GitHub GET %s/pulls/%d did not match the trusted draft", repo, number)}
	}
	return nil
}

func (g githubAPI) getDraftPR(ctx context.Context, repo, token string, number int64) (pullRequestResponse, error) {
	var pr pullRequestResponse
	err := g.call(ctx, http.MethodGet, fmt.Sprintf("%s/pulls/%d", repo, number), token, http.StatusOK, nil, &pr)
	return pr, err
}

func (g githubAPI) awaitDraftPR(ctx context.Context, repo, token string, a TaskAssignment, commit string) (int64, error) {
	owner, _, _ := strings.Cut(a.Repository, "/")
	query := url.Values{}
	query.Set("state", "all")
	query.Set("head", owner+":"+a.PublishBranch)
	query.Set("per_page", "10")
	var number int64
	err := awaitPublication(ctx, "find assigned draft GET "+repo+"/pulls", func(ctx context.Context) error {
		var prs []pullRequestResponse
		if err := g.call(ctx, http.MethodGet, repo+"/pulls?"+query.Encode(), token, http.StatusOK, nil, &prs); err != nil {
			return err
		}
		if len(prs) == 0 {
			return errDraftNotVisible
		}
		if len(prs) != 1 || !prs[0].matchesDraft(a, commit, 0) {
			return publicationError{execution.PublishConflict, errors.New("unexpected existing pull request state during reconciliation")}
		}
		number = prs[0].Number
		return nil
	})
	return number, err
}

type publicationError struct {
	reason execution.Reason
	error
}

func (e publicationError) Unwrap() error { return e.error }

var (
	errRefUnchanged    = errors.New("task ref still appears unchanged")
	errDraftNotVisible = errors.New("expected draft is not visible")
)

func hasStatus(err error, code int) bool {
	var status githubStatus
	return errors.As(err, &status) && status.code == code
}

func transientGitHubError(err error) bool {
	var status githubStatus
	if errors.As(err, &status) {
		switch status.code {
		case 408, 500, 502, 503, 504:
			return true
		}
	}
	var uncertain githubUncertain
	return errors.As(err, &uncertain)
}

func canReconcileMutation(ctx context.Context, err error) bool {
	// 409/422 can mean the ref or draft already exists. Look only for the
	// exact intended result; never retry the write on the strength of a 404.
	return ctx.Err() == nil && (transientGitHubError(err) ||
		hasStatus(err, http.StatusNotFound) || hasStatus(err, http.StatusConflict) || hasStatus(err, http.StatusUnprocessableEntity))
}

// awaitPublication only polls reads of the recorded write's result. Give
// ordinary reads their normal RPC deadline, then allow four short backoffs
// for propagation, with at most five more seconds occupying the publisher.
func awaitPublication(ctx context.Context, operation string, read func(context.Context) error) error {
	err := read(ctx)
	poll, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for delay := 100 * time.Millisecond; ; delay *= 2 {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		if poll.Err() != nil {
			return publicationError{execution.PublishVerifyFailed, fmt.Errorf("%s: read recovery window expired", operation)}
		}
		if err == nil {
			return nil
		}
		notVisible := hasStatus(err, http.StatusNotFound) || errors.Is(err, errRefUnchanged) || errors.Is(err, errDraftNotVisible)
		if !notVisible && !transientGitHubError(err) {
			var failure publicationError
			if errors.As(err, &failure) {
				return publicationError{failure.reason, fmt.Errorf("%s: %w", operation, err)}
			}
			return publicationError{execution.PublishVerifyFailed, fmt.Errorf("%s: %w", operation, err)}
		}
		if delay > 800*time.Millisecond {
			if notVisible {
				return publicationError{execution.PublishNotVisible, fmt.Errorf("%s: could not confirm remote visibility: %w", operation, err)}
			}
			return publicationError{execution.PublishVerifyFailed, fmt.Errorf("%s: verification reads kept failing: %w", operation, err)}
		}
		execution.Detail(ctx, operation, fmt.Sprintf("retrying read after %v: %v", delay, err))
		timer := time.NewTimer(delay)
		select {
		case <-poll.Done():
			timer.Stop()
		case <-timer.C:
			err = read(poll)
		}
	}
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
	execution.Detail(ctx, "GitHub "+string(stage), err.Error())
	var failure publicationError
	e := execution.Failure(stage, reason, err)
	if (stage == execution.Commit || stage == execution.Branch || stage == execution.Draft) &&
		ctx.Err() == nil && errors.As(err, &failure) {
		e.Reason = failure.reason
	}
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

func (g githubAPI) awaitCommit(ctx context.Context, repo, token, sha, tree, parent string) error {
	return awaitPublication(ctx, "verify commit GET "+repo+"/git/commits/"+sha, func(ctx context.Context) error {
		return g.verifyCommit(ctx, repo, token, sha, tree, parent)
	})
}

func (g githubAPI) verifyCommit(ctx context.Context, repo, token, sha, wantTree, wantParent string) error {
	var commit gitCommit
	if err := g.call(ctx, http.MethodGet, repo+"/git/commits/"+sha, token, http.StatusOK, nil, &commit); err != nil {
		return err
	}
	if commit.SHA != sha {
		return publicationError{execution.PublishConflict, errors.New("GitHub returned a mismatched commit hash")}
	}
	if wantTree != "" && commit.Tree.SHA != wantTree {
		return publicationError{execution.PublishConflict, errors.New("local commit tree does not match the GitHub commit")}
	}
	if wantParent != "" {
		if len(commit.Parents) != 1 || commit.Parents[0].SHA != wantParent {
			return publicationError{execution.PublishConflict, errors.New("GitHub commit parent does not match trusted task history")}
		}
	}
	return nil
}

func (g githubAPI) verifyAncestry(ctx context.Context, repo, token, startCommit string, chain []string) error {
	if len(chain) == 0 {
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
	path := repo + "/git/ref/heads/" + branch
	err := g.call(ctx, http.MethodGet, path, token, http.StatusOK, nil, &existing)
	if expectedSHA == "" && hasStatus(err, http.StatusNotFound) {
		return nil
	}
	if err != nil {
		return publicationError{execution.PublishVerifyFailed, fmt.Errorf("verify task branch before publishing: %w", err)}
	}
	if expectedSHA == "" || !existing.matches("refs/heads/"+branch, expectedSHA) {
		return publicationError{execution.PublishConflict, fmt.Errorf("GitHub GET %s found an unexpected task branch or commit", path)}
	}
	return nil
}

func (g githubAPI) createCommit(ctx context.Context, repo, token string, a TaskAssignment, parent string, p preparedPatch) (string, error) {
	var tree treeAck
	if err := g.call(ctx, http.MethodPost, repo+"/git/trees", token, http.StatusCreated,
		p.tree, &tree); err != nil {
		return "", publicationError{execution.TreeWriteFailed, fmt.Errorf("create GitHub tree: %w", err)}
	}
	if tree.SHA != p.resultTree {
		return "", publicationError{execution.PublishConflict, errors.New("GitHub POST /git/trees acknowledged a tree that differs from the verified patch")}
	}
	message := "chore(basecamp): publish approved job " + a.TaskID + "\n\n" +
		"Basecamp-Repository: https://github.com/" + a.Repository + "\n" +
		"Basecamp-Job: " + a.TaskID + "\n"
	// Let GitHub attribute the author and committer to the authenticated App bot.
	var commit gitCommit
	if err := g.call(ctx, http.MethodPost, repo+"/git/commits", token, http.StatusCreated, map[string]any{
		"message": message,
		"tree":    tree.SHA,
		"parents": []string{parent},
	}, &commit); err != nil {
		return "", publicationError{execution.CommitWriteFailed, err}
	}
	if gitinput.ObjectFormat(commit.SHA) != "sha1" || commit.Tree.SHA != tree.SHA ||
		len(commit.Parents) != 1 || commit.Parents[0].SHA != parent {
		return "", publicationError{execution.PublishConflict, fmt.Errorf("GitHub POST /git/commits acknowledged an unexpected commit for job %s", a.TaskID)}
	}
	return commit.SHA, nil
}
