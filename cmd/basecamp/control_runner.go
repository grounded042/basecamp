package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/publish"
	"github.com/grounded042/basecamp/internal/secretstore"
	"github.com/grounded042/basecamp/internal/siwc"
	"github.com/grounded042/basecamp/internal/tart"
)

const mockTimeout = 10 * time.Second

type projectRunner struct {
	dir           string
	secretsDir    string
	allowStanding bool
	toolPins      *daemonToolPins
}

func (r projectRunner) Diagnostics() control.Diagnostics {
	storage := tartStorageStatus(tart.InspectStorage())
	d := control.Diagnostics{
		AllowStanding: r.allowStanding,
		SecretsDir:    r.secretsDir,
		TartStorage:   &storage,
	}
	if r.secretsDir != "" {
		d.Credentials = &control.CredentialStatus{
			SIWC:         inspectCredentialMetadata(r.secretsDir, "siwc", "session.json"),
			GitHubAppKey: inspectCredentialMetadata(r.secretsDir, "github-app", "app-key.pem"),
		}
	}
	return d
}

func tartStorageStatus(home, warning string, err error) control.StorageStatus {
	status := control.StorageStatus{Path: home}
	switch {
	case err != nil:
		status.State = "blocked"
		status.Detail = err.Error()
		switch {
		case errors.Is(err, syscall.EPERM):
			status.Hint = "Check the macOS TCC log for a Removable Volumes denial attributed to the Basecamp LaunchDaemon."
		case errors.Is(err, syscall.EACCES):
			status.Hint = "Check path permissions and ACLs for the Basecamp service account."
		case errors.Is(err, os.ErrNotExist):
			status.Hint = "Check that the configured APFS volume is mounted and its private tart directory exists."
		}
	case home == "":
		status.State = "temporary"
	case warning != "":
		status.State = "warning"
		status.Detail = warning
	default:
		status.State = "ready"
	}
	return status
}

// inspectCredentialMetadata performs a strictly read-only metadata check on a
// credential store path without reading secret contents or modifying disk state.
func inspectCredentialMetadata(root, subDir, fileName string) string {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root ||
		root == "/nix/store" || strings.HasPrefix(root, "/nix/store/") {
		return "unsafe"
	}
	checkDir := func(path string) (exists bool, safe bool) {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, true
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
			!privateOwner(info) || info.Mode()&secretstore.PermMask != secretstore.DirPerm ||
			secretstore.CheckNoACLPath(path) != nil {
			return true, false
		}
		return true, true
	}
	exists, safe := checkDir(root)
	if !safe {
		return "unsafe"
	}
	if !exists {
		return "not_enrolled"
	}
	subPath := filepath.Join(root, subDir)
	exists, safe = checkDir(subPath)
	if !safe {
		return "unsafe"
	}
	if !exists {
		return "not_enrolled"
	}
	filePath := filepath.Join(subPath, fileName)
	info, err := os.Lstat(filePath)
	if errors.Is(err, os.ErrNotExist) {
		return "not_enrolled"
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		!privateOwner(info) || info.Mode()&secretstore.PermMask != secretstore.FilePerm ||
		secretstore.CheckNoACLPath(filePath) != nil {
		return "unsafe"
	}
	return "present"
}

type projectGrant struct {
	Mode   string `json:"mode"`
	Policy string `json:"standing_policy,omitempty"`
	SHA256 string `json:"standing_sha256,omitempty"`
}

func (r projectRunner) grant(id, pin string) (projectGrant, string, error) {
	var grant projectGrant
	if !control.ValidID(id) {
		return grant, "", &control.ProfileError{
			Reason:  control.ReasonProfileInvalid,
			Message: "invalid project ID",
		}
	}
	if control.PrivateDir(r.dir) != nil {
		return grant, "", &control.ProfileError{
			Reason:  control.ReasonProfileDirUnsafe,
			Message: "project grants require an owner-only mode-0700 profiles directory",
			Hint:    "Verify the daemon state profiles directory is owned by the service account with mode 0700.",
		}
	}
	profilePath := filepath.Join(r.dir, id+".json")
	if _, err := os.Lstat(profilePath); errors.Is(err, os.ErrNotExist) {
		return grant, "", &control.ProfileError{
			Reason:  control.ReasonProfileMissing,
			Message: fmt.Sprintf("project profile %q is missing", id+".json"),
			Hint:    fmt.Sprintf("Create an owner-only (0600) project profile for %q before registering it.", id),
		}
	}
	f, err := openPrivate(profilePath, os.O_RDONLY)
	if err != nil {
		return grant, "", &control.ProfileError{
			Reason:  control.ReasonProfileUnsafe,
			Message: fmt.Sprintf("project profile %q must be an owner-only regular file (mode 0600, no symlinks)", id+".json"),
			Hint:    "Verify project profile ownership, mode 0600, and that it is not a symlink.",
		}
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || len(data) > 4096 || dec.Decode(&grant) != nil || dec.Decode(new(any)) != io.EOF {
		return grant, "", &control.ProfileError{
			Reason:  control.ReasonProfileInvalid,
			Message: "project profile JSON is invalid",
			Hint:    "Fix the project profile JSON so it selects 'mock' or an absolute SHA-256-pinned standing policy.",
		}
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if pin != "" && pin != digest {
		return grant, "", &control.ProfileError{
			Reason:  control.ReasonProfileModified,
			Message: "project profile changed since registration",
			Hint:    fmt.Sprintf("Verify the profile change, then pause, clear active jobs, run 'basecamp project register %s', and resume.", id),
		}
	}
	if (grant.Mode == "mock" && grant.Policy == "" && grant.SHA256 == "") ||
		(grant.Mode == "standing" && filepath.IsAbs(grant.Policy) && hexDigest(grant.SHA256, 64)) {
		return grant, digest, nil
	}
	return grant, "", &control.ProfileError{
		Reason:  control.ReasonProfileInvalid,
		Message: "profile must select mock or provide an absolute, SHA-256-pinned standing policy",
		Hint:    "Set mode to 'mock' or provide absolute standing_policy and 64-hex standing_sha256.",
	}
}

func readStandingPolicyDetailed(name, dir, pin string) (standingPolicy, error) {
	var p standingPolicy
	if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return p, &control.ProfileError{
			Reason:  control.ReasonStandingPolicyMissing,
			Message: "standing policy file is missing",
			Hint:    "Restore or configure the owner-only (0600) standing policy referenced by the project profile, re-pin its SHA-256, and re-register.",
		}
	}
	f, err := openPrivate(name, os.O_RDONLY)
	if err != nil {
		return p, &control.ProfileError{
			Reason:  control.ReasonStandingPolicyUnsafe,
			Message: "standing policy must be an owner-only regular file (mode 0600, no symlinks)",
			Hint:    "Verify standing policy ownership, mode 0600, and that it is not a symlink.",
		}
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 16<<10+1))
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || len(data) > 16<<10 || dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF {
		return p, &control.ProfileError{
			Reason:  control.ReasonStandingPolicyInvalid,
			Message: "standing policy JSON is invalid",
			Hint:    "Fix the standing policy JSON (unknown or legacy fields are rejected), re-pin its SHA-256, and re-register.",
		}
	}
	p.policyDigest = fmt.Sprintf("%x", sha256.Sum256(data))
	if pin != "" && p.policyDigest != pin {
		return p, &control.ProfileError{
			Reason:  control.ReasonStandingPolicyModified,
			Message: "standing policy no longer matches the registered SHA-256",
			Hint:    "Verify the standing policy change, update standing_sha256 in the project profile, pause, re-register, and resume.",
		}
	}
	if p.Subscription.StoreDir == "" {
		p.Subscription.StoreDir = filepath.Join(dir, "siwc")
	}
	return p, nil
}

// usageBlockReasons is the single authoritative standing policy usage
// validation shared by standalone admission (checkUsage) and control/CLI
// diagnostics.
func (p standingPolicy) usageBlockReasons(now time.Time) []string {
	var reasons []string
	if !p.IncludedUsageOnly {
		reasons = append(reasons, control.ReasonStandingIncludedUsageRequired)
	}
	if p.MaxAttempts < 1 || p.MaxAttempts > 100 {
		reasons = append(reasons, control.ReasonStandingAttemptLimitInvalid)
	}
	if (p.MaxTaskSeconds != nil && *p.MaxTaskSeconds <= 0) ||
		(p.MaxInferenceRequests != nil && *p.MaxInferenceRequests <= 0) {
		reasons = append(reasons, control.ReasonStandingLimitsInvalid)
	}
	if !now.Before(p.ExpiresAt) {
		reasons = append(reasons, control.ReasonStandingAuthorizationExpired)
	}
	return reasons
}

func standingUsageError(reasons []string) error {
	if len(reasons) == 0 {
		return nil
	}
	for _, r := range reasons {
		if r != control.ReasonStandingLimitsInvalid {
			return errors.New("standing policy requires an unexpired included-usage authorization for 1–100 attempts")
		}
	}
	return errors.New("standing policy optional max_task_seconds and max_inference_requests must be positive when set")
}

// authorizationBlockReasons is the single authoritative standing authorization
// check combining daemon standing mode, policy usage rules, cumulative attempt
// accounting, and configured model validation.
func (p standingPolicy) authorizationBlockReasons(now time.Time, usedAttempts int, allowStanding bool) []string {
	var reasons []string
	if !allowStanding {
		reasons = append(reasons, control.ReasonStandingExecutionDisabled)
	}
	reasons = append(reasons, p.usageBlockReasons(now)...)
	if usedAttempts >= p.MaxAttempts {
		reasons = append(reasons, control.ReasonStandingAllowanceExhausted)
	}
	if p.Subscription.Model == "" {
		reasons = append(reasons, control.ReasonStandingModelMissing)
	} else if siwc.ValidateModelSlug(p.Subscription.Model) != nil {
		reasons = append(reasons, control.ReasonStandingModelInvalid)
	}
	if _, err := publish.ResolveStandingScope(p.Scope, p.AllowedPaths); err != nil {
		reasons = append(reasons, control.ReasonStandingScopeInvalid)
	}
	return reasons
}

func (r projectRunner) Profile(id, pin string) (control.Profile, error) {
	grant, digest, err := r.grant(id, pin)
	if err != nil {
		return control.Profile{}, err
	}
	profile := control.Profile{Pin: digest, Mode: grant.Mode}
	if grant.Mode == "mock" {
		profile.Allowed = true
		secs := int(mockTimeout.Seconds())
		profile.MaxTaskSeconds = &secs
		return profile, nil
	}
	dir, err := standingDir(grant.Policy)
	if err != nil {
		return profile, &control.ProfileError{
			Reason:  control.ReasonStandingDirUnsafe,
			Message: err.Error(),
			Hint:    "Ensure the standing policy lives in an owner-only mode-0700 directory.",
		}
	}
	p, err := readStandingPolicyDetailed(grant.Policy, dir, grant.SHA256)
	if err != nil {
		return profile, err
	}
	if r.toolPins != nil && r.allowStanding {
		if err := r.toolPins.check(); err != nil {
			return profile, &control.ProfileError{
				Reason:  control.ReasonStandingToolsUnapproved,
				Message: err.Error(),
				Hint:    "Check the root-controlled tools and worker image in the current nix-darwin deployment.",
			}
		}
	}
	used, err := countAttempts(dir)
	if err != nil {
		return profile, &control.ProfileError{
			Reason:  control.ReasonStandingLedgerUnavailable,
			Message: "standing attempt ledger is unavailable",
			Hint:    "Verify permissions and readability of the standing policy directory.",
		}
	}
	profile.Repository, profile.RepositoryID, profile.TargetBranch, profile.ExpiresAt = p.Repository, p.RepositoryID, p.TargetBranch, p.ExpiresAt
	profile.Model = p.Subscription.Model
	profile.StandingPolicy = grant.Policy
	if effectiveScope, err := publish.ResolveStandingScope(p.Scope, p.AllowedPaths); err == nil {
		profile.Scope = effectiveScope
	} else if p.Scope != "" {
		profile.Scope = p.Scope
	} else {
		profile.Scope = publish.StandingScopePaths
	}
	profile.AllowedPaths = slices.Clone(p.AllowedPaths)
	profile.AttemptLimit, profile.AttemptsUsed = p.MaxAttempts, used
	profile.AttemptsRemaining = max(0, p.MaxAttempts-used)
	if p.MaxInferenceRequests != nil && *p.MaxInferenceRequests > 0 {
		v := *p.MaxInferenceRequests
		profile.MaxInferenceRequests = &v
	}
	if p.MaxTaskSeconds != nil && *p.MaxTaskSeconds > 0 {
		v := *p.MaxTaskSeconds
		profile.MaxTaskSeconds = &v
	}
	profile.BlockedReasons = p.authorizationBlockReasons(time.Now(), used, r.allowStanding)
	profile.Allowed = len(profile.BlockedReasons) == 0
	return profile, nil
}

func (r projectRunner) Run(ctx context.Context, p control.Project, j control.Job, log func(string) error) (*control.Review, error) {
	grant, _, err := r.grant(p.ID, p.Pin)
	if err != nil {
		return nil, execution.Finish(ctx, execution.Policy, execution.PolicyUnavailable, err)
	}
	if grant.Mode == "mock" {
		if j.ReviewRequest != nil {
			return nil, execution.Finish(ctx, execution.Policy, execution.PolicyUnavailable, errors.New("independent review requires standing execution"))
		}
		return runControlMock(ctx, log)
	}
	if !r.allowStanding || ctx.Err() != nil {
		return nil, execution.Finish(ctx, execution.Policy, execution.PolicyUnavailable,
			errors.Join(ctx.Err(), errors.New("standing execution refused")))
	}
	policy, dir, lock, err := loadPinnedStandingPolicy(grant.Policy, grant.SHA256)
	if err != nil {
		return nil, execution.Finish(ctx, execution.Policy, execution.PolicyUnavailable, err)
	}
	defer lock.Close()
	if r.toolPins != nil {
		if err := r.toolPins.check(); err != nil {
			return nil, execution.Finish(ctx, execution.Policy, execution.PolicyUnavailable, err)
		}
		policy = r.toolPins.apply(policy)
	}
	storageNotice := func(message string) error {
		execution.Progress(ctx, message)
		return nil
	}
	var review *standingReview
	if j.ReviewRequest != nil {
		review = &standingReview{request: *j.ReviewRequest, repository: j.Repository, repositoryID: j.RepositoryID}
	}
	err = policy.executeJob(tart.WithStorageNotice(ctx, storageNotice), dir, j.Task, policy.Subscription.Action, nil,
		standingExecution{id: j.ID, review: review, recheck: func() error {
			if _, _, err := r.grant(p.ID, p.Pin); err != nil {
				return err
			}
			_, err := readStandingPolicy(grant.Policy, dir, grant.SHA256)
			return err
		}})
	if err != nil || review == nil {
		return nil, err
	}
	return &control.Review{Kind: "independent", URL: fmt.Sprintf("https://github.com/%s/pull/%d", review.repository, review.report.PullRequest), Report: &review.report}, nil
}

func runControlMock(ctx context.Context, log func(string) error) (*control.Review, error) {
	ctx, stop := context.WithTimeout(ctx, mockTimeout)
	defer stop()
	if err := log("Running the deterministic mock."); err != nil {
		return nil, err
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
	}
	if err := log("Mock review is ready."); err != nil {
		return nil, err
	}
	return &control.Review{Kind: "mock"}, nil
}
