package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/publish"
	"github.com/grounded042/basecamp/internal/secretstore"
)

const standingEnrollUsage = "usage: basecamp standing enroll <project> -from PROJECT -repository OWNER/REPO -repository-id ID -source MIRROR (-repository-wide | -paths PATH[,PATH...]) -attempts N -expires RFC3339 [-branch BRANCH] [-model SLUG] [-state DIR] [-dry-run]"

type standingEnrollOptions struct {
	state, project, from, expires, model string
	target                               publish.Request
	attempts                             int
	paths                                []string
	repositoryWide, dryRun               bool
}

type standingEnrollDeps struct {
	verifyTarget func(context.Context, publish.Request) (string, error)
	confirm      func(summary, expected string) (bool, error)
	writeHooks   *atomicWriteHooks
}

func runStandingEnrollCLI(ctx context.Context, state string, args []string) error {
	opts := standingEnrollOptions{state: state}
	fs := flag.NewFlagSet("basecamp standing enroll", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), standingEnrollUsage)
		fs.PrintDefaults()
	}
	fs.StringVar(&opts.state, "state", state, "private daemon state directory")
	fs.StringVar(&opts.from, "from", "", "registered standing project whose enrolled credentials and approved tools to reuse")
	fs.StringVar(&opts.target.Repository, "repository", "", "canonical GitHub owner/repository name")
	fs.Int64Var(&opts.target.RepositoryID, "repository-id", 0, "GitHub numeric repository ID")
	fs.StringVar(&opts.target.Source, "source", "", "absolute path to the approved local Git mirror")
	fs.StringVar(&opts.target.TargetBranch, "branch", "", "branch to pin (defaults to the verified GitHub default branch)")
	fs.StringVar(&opts.model, "model", "", "approved SIWC model slug (defaults to the source project's model)")
	fs.IntVar(&opts.attempts, "attempts", 0, "maximum attempts for this new project (1–100)")
	fs.StringVar(&opts.expires, "expires", "", "expiry in RFC3339 format")
	fs.BoolVar(&opts.repositoryWide, "repository-wide", false, "authorize repository-wide draft PR proposals")
	fs.Func("paths", "authorize only these relative .md/.txt paths (comma-separated or repeatable)", func(value string) error {
		opts.paths = append(opts.paths, strings.Split(value, ",")...)
		return nil
	})
	fs.BoolVar(&opts.dryRun, "dry-run", false, "validate and preview without modifying authorization or registration")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pos := fs.Args()
	if len(pos) > 0 {
		opts.project = pos[0]
		if err := fs.Parse(pos[1:]); err != nil {
			return err
		}
	}
	if opts.project == "" || fs.NArg() != 0 {
		return errors.New(standingEnrollUsage)
	}
	explicit := opts.state
	dir, source := resolveControlStateDir(opts.state)
	opts.state = dir
	op := detectOperatorCommands(explicit, dir, source)
	if err := executeStandingEnroll(ctx, opts, os.Stdout, standingEnrollDeps{}); err != nil {
		return errors.New(op.adaptHint(err.Error()))
	}
	if !opts.dryRun {
		_, err := fmt.Fprintf(os.Stdout, "Enrolled %s and registered it paused. After review, run '%s' to enable submissions.\n",
			opts.project, op.routine("project", "resume", opts.project))
		return err
	}
	return nil
}

func executeStandingEnroll(ctx context.Context, opts standingEnrollOptions, output io.Writer, deps standingEnrollDeps) error {
	if os.Geteuid() == 0 {
		return errors.New("standing enrollment requires the unprivileged service account")
	}
	if !control.ValidID(opts.project) || !control.ValidID(opts.from) || opts.project == opts.from {
		return errors.New("specify distinct valid new project and -from project IDs")
	}
	for _, path := range []string{opts.state, opts.target.Source} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, 0) {
			return errors.New("enrollment requires clean absolute state and source paths")
		}
	}
	expires, err := time.Parse(time.RFC3339, opts.expires)
	if err != nil {
		return errors.New("-expires must be a future RFC3339 timestamp")
	}
	scope := publish.StandingScopePaths
	if opts.repositoryWide {
		scope = publish.StandingScopeRepository
	}
	if _, err := publish.ResolveStandingScope(scope, opts.paths); err != nil {
		return fmt.Errorf("select -repository-wide or a valid -paths allowlist: %w", err)
	}
	policy := standingPolicy{
		ExpiresAt: expires.UTC(), MaxAttempts: opts.attempts, IncludedUsageOnly: true,
		Source: opts.target.Source, Repository: opts.target.Repository, RepositoryID: opts.target.RepositoryID,
		TargetBranch: opts.target.TargetBranch, Scope: scope, AllowedPaths: opts.paths,
	}
	if err := policy.checkUsage(time.Now()); err != nil {
		return err
	}
	profiles := filepath.Join(opts.state, "profiles")
	standing := filepath.Join(opts.state, "standing")
	policyDir := filepath.Join(standing, strconv.FormatInt(policy.RepositoryID, 10))
	profilePath := filepath.Join(profiles, opts.project+".json")
	source, pin, err := enrollmentInputs(ctx, opts, profiles, policyDir, profilePath)
	if err != nil {
		return err
	}
	policy.Tart, policy.Codex = source.Tart, source.Codex
	policy.Image, policy.ImageSHA256 = source.Image, source.ImageSHA256
	policy.Publisher, policy.PublisherSHA256 = source.Publisher, source.PublisherSHA256
	policy.AppID, policy.InstallationID, policy.AppKeyDir = source.AppID, source.InstallationID, source.AppKeyDir
	policy.Subscription = source.Subscription
	policy.MaxTaskSeconds, policy.MaxInferenceRequests = source.MaxTaskSeconds, source.MaxInferenceRequests
	if opts.model != "" {
		policy.Subscription.Model = opts.model
	}
	if reasons := policy.authorizationBlockReasons(time.Now(), 0, true); len(reasons) != 0 {
		return fmt.Errorf("invalid standing authorization: %s", strings.Join(reasons, ", "))
	}
	target := opts.target
	target.AppID, target.InstallationID, target.KeyDir = policy.AppID, policy.InstallationID, policy.AppKeyDir
	if err := publish.ValidateTarget(target); err != nil {
		return err
	}
	if !filepath.IsAbs(target.KeyDir) || filepath.Clean(target.KeyDir) != target.KeyDir ||
		sameOrNestedPath(target.KeyDir, policy.Subscription.StoreDir) {
		return errors.New("the source project must have separate absolute GitHub App and subscription stores")
	}
	verify := deps.verifyTarget
	if verify == nil {
		verify = publish.VerifyEnrollmentTarget
	}
	checkReadiness := func() (string, string, error) {
		branch, appErr := verify(ctx, target)
		if appErr == nil {
			appErr = publish.ValidateBranchName(branch)
			if appErr == nil && target.TargetBranch != "" && branch != target.TargetBranch {
				appErr = errors.New("verified branch differs from the selected branch")
			}
		}
		appStatus := "verified for the repository and branch; scoped token revoked"
		if appErr != nil {
			appErr = fmt.Errorf("GitHub App or target check failed: %w", appErr)
			appStatus = "blocked"
		} else {
			policy.TargetBranch = branch
		}
		siwcStatus := "local renewable session present; live model access checked at job admission"
		siwcErr := policy.Subscription.CheckLocalSession()
		if siwcErr != nil {
			siwcErr = fmt.Errorf("SIWC session not ready for project %q: %w", opts.from, siwcErr)
			siwcStatus = "blocked"
		}
		return appStatus, siwcStatus, errors.Join(appErr, siwcErr, ctx.Err())
	}
	appStatus, siwcStatus, readyErr := checkReadiness()
	summary := enrollmentSummary(opts, policy, appStatus, siwcStatus)
	if opts.dryRun || readyErr != nil {
		_, err := fmt.Fprint(output, summary)
		return errors.Join(readyErr, err)
	}
	confirm := deps.confirm
	if confirm == nil {
		confirm = promptStandingConfirmation
	}
	approved, err := confirm(summary, "enroll "+opts.project)
	if err != nil {
		return err
	}
	if !approved {
		return errors.New("enrollment canceled; no authorization or registration was changed")
	}
	// Pin the branch the owner saw, even if GitHub's default changes later.
	target.TargetBranch = policy.TargetBranch
	if _, _, err := checkReadiness(); err != nil {
		return err
	}
	current, currentPin, err := enrollmentInputs(ctx, opts, profiles, policyDir, profilePath)
	if err != nil {
		return err
	}
	if currentPin != pin || current.policyDigest != source.policyDigest {
		return errors.New("the source grant changed during confirmation; review a new preview")
	}
	if err := policy.checkUsage(time.Now()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := createEnrollmentFiles(opts.state, policyDir, profilePath, policy, deps.writeHooks); err != nil {
		return err
	}
	// Older daemons reject unknown fields; this request cannot silently use
	// legacy unpaused registration if the daemon was replaced since preview.
	raw, err := control.Request(ctx, opts.state, "POST", "/projects", map[string]any{"id": opts.project, "create_only": true})
	if err != nil {
		return fmt.Errorf("saved pinned authorization, but registration was not confirmed (%w); inspect state and, if needed, run 'basecamp project register %s' before resuming", err, opts.project)
	}
	var registered control.ProjectView
	if json.Unmarshal(raw, &registered) != nil || registered.ID != opts.project || !registered.Paused {
		return errors.New("saved pinned authorization, but the daemon did not confirm paused registration; inspect the project")
	}
	return nil
}

// Read the pinned source grant and refuse to replace any project, staged
// authorization, or ledger. No locks or directories are created by preview.
func enrollmentInputs(ctx context.Context, opts standingEnrollOptions, profiles, policyDir, profilePath string) (standingPolicy, string, error) {
	var source standingPolicy
	for _, dir := range []string{opts.state, profiles, filepath.Dir(policyDir)} {
		if err := checkStrictPrivateDir(dir); err != nil && !(dir == filepath.Dir(policyDir) && errors.Is(err, os.ErrNotExist)) {
			return source, "", fmt.Errorf("unsafe enrollment directory %q: %w", dir, err)
		}
	}
	for _, path := range []string{policyDir, profilePath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return source, "", fmt.Errorf("enrollment destination %q already exists or cannot be inspected", path)
		}
	}
	raw, err := control.Request(ctx, opts.state, "GET", "/status", nil)
	if err != nil {
		return source, "", fmt.Errorf("enrollment requires the running private control daemon: %w", err)
	}
	var status control.Status
	if json.Unmarshal(raw, &status) != nil || !status.NewStandingStartsPaused {
		return source, "", errors.New("enrollment requires a daemon that registers new standing projects paused")
	}
	raw, err = control.Request(ctx, opts.state, "GET", "/projects", nil)
	if err != nil {
		return source, "", err
	}
	var projects []control.Project
	if err := json.Unmarshal(raw, &projects); err != nil {
		return source, "", err
	}
	pins := make(map[string]string, len(projects))
	for _, p := range projects {
		if p.ID == opts.project {
			return source, "", errors.New("the new project ID is already registered")
		}
		pins[p.ID] = p.Pin
	}
	entries, err := os.ReadDir(profiles)
	if err != nil {
		return source, "", err
	}
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !control.ValidID(id) {
			continue
		}
		grant, digest, _, err := readStrictProjectGrant(filepath.Join(profiles, entry.Name()))
		if err != nil {
			return source, "", err
		}
		if pin, exists := pins[id]; exists && pin != digest {
			return source, "", fmt.Errorf("profile for %q does not match the daemon's registered pin", id)
		}
		if id != opts.from {
			delete(pins, id)
		}
		if grant.Mode != "standing" {
			continue
		}
		dir, err := standingDir(grant.Policy)
		if err != nil {
			return source, "", err
		}
		if err := checkStrictPrivateDir(dir); err != nil {
			return source, "", err
		}
		p, _, err := readStrictStandingPolicy(grant.Policy, dir)
		if err != nil {
			return source, "", err
		}
		if p.policyDigest != grant.SHA256 {
			return source, "", fmt.Errorf("standing policy for %q does not match its pinned digest", id)
		}
		if p.RepositoryID == opts.target.RepositoryID || strings.EqualFold(p.Repository, opts.target.Repository) {
			return source, "", fmt.Errorf("repository already has authorization under project %q; use that project and its attempt ledger", id)
		}
		if id == opts.from {
			source = p
		}
	}
	pin := pins[opts.from]
	delete(pins, opts.from)
	if len(pins) != 0 {
		return source, "", errors.New("a registered project profile is missing; reconcile existing registration before enrolling")
	}
	if pin == "" || source.policyDigest == "" {
		return source, "", errors.New("-from must name an existing registered standing project with a pinned grant")
	}
	return source, pin, nil
}

func createEnrollmentFiles(state, dir, profile string, policy standingPolicy, hooks *atomicWriteHooks) error {
	policyPath := filepath.Join(dir, "policy.json")
	data, err := marshalPrettyJSON(policy)
	if err != nil {
		return err
	}
	if len(data) > 16<<10 {
		return errors.New("generated standing policy exceeds the existing size limit")
	}
	grant, err := marshalPrettyJSON(projectGrant{Mode: "standing", Policy: policyPath, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))})
	if err != nil {
		return err
	}
	if len(grant) > 4096 {
		return errors.New("generated project profile exceeds the existing size limit")
	}
	parent := filepath.Dir(dir)
	if err := os.Mkdir(parent, 0o700); err == nil {
		if err := syncEnrollmentDir(state); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := checkStrictPrivateDir(parent); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fmt.Errorf("could not reserve a fresh standing ledger: %w", err)
	}
	rollback := func(cause error, removePolicy bool) error {
		var rmErr error
		if removePolicy {
			rmErr = os.Remove(policyPath)
		}
		rmErr = errors.Join(rmErr, os.Remove(dir), syncEnrollmentDir(parent))
		if rmErr != nil {
			return fmt.Errorf("enrollment failed (%w); cleanup of new authorization was incomplete (%v); inspect %q", cause, rmErr, dir)
		}
		return cause
	}
	if err := syncEnrollmentDir(parent); err != nil {
		return rollback(err, false)
	}
	if err := installPrivateFileAtomic(policyPath, data, true, hooks, 1); err != nil {
		return rollback(err, atomicInstallVisible(err))
	}
	if err := installPrivateFileAtomic(profile, grant, true, hooks, 1); err != nil {
		if atomicInstallVisible(err) {
			return fmt.Errorf("new authorization files are visible, but profile write durability was not confirmed; inspect before registering: %w", err)
		}
		return rollback(err, true)
	}
	return nil
}

func atomicInstallVisible(err error) bool {
	var aw *atomicWriteError
	return errors.As(err, &aw) && aw.Replaced
}

func syncEnrollmentDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(secretstore.SyncFile(f), f.Close())
}

func enrollmentSummary(opts standingEnrollOptions, p standingPolicy, app, siwc string) string {
	var b strings.Builder
	if opts.dryRun {
		fmt.Fprintln(&b, "Dry run — no authorization or registration was changed.")
	}
	branch := p.TargetBranch
	if branch == "" {
		branch = "(GitHub default; unresolved)"
	}
	fmt.Fprintf(&b, "Standing enrollment for %q (starts paused)\n", opts.project)
	fmt.Fprintf(&b, "  repository:    %s (id %d)\n  target branch: %s\n  source mirror: %q\n", p.Repository, p.RepositoryID, branch, p.Source)
	fmt.Fprintf(&b, "  scope:         %s\n  model:         %s\n", describeStandingScope(p.Scope, p.AllowedPaths), p.Subscription.Model)
	fmt.Fprintf(&b, "  usage:         included only; confirm automatic credit purchases are off in ChatGPT Settings\n")
	fmt.Fprintf(&b, "  attempts:      0/%d used (new ledger)\n  expires:       %s\n", p.MaxAttempts, p.ExpiresAt.Format(time.RFC3339Nano))
	fmt.Fprintf(&b, "  limits:        %s\n", formatBudgetSummary(control.Budget{MaxTaskSeconds: p.MaxTaskSeconds, MaxInferenceRequests: p.MaxInferenceRequests}))
	fmt.Fprintf(&b, "  credentials:   reuse from %q\n  GitHub App:    %s\n  SIWC:          %s\n", opts.from, app, siwc)
	return b.String()
}
