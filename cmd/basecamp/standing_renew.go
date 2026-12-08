package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/secretstore"
	"github.com/grounded042/basecamp/internal/siwc"
)

type standingInspectResult struct {
	Project           string    `json:"project"`
	ProfilePath       string    `json:"profile_path"`
	ProfileSHA256     string    `json:"profile_sha256"`
	PolicyPath        string    `json:"standing_policy"`
	PinnedSHA256      string    `json:"pinned_sha256"`
	ActualSHA256      string    `json:"actual_sha256"`
	DigestMatch       bool      `json:"digest_match"`
	Repository        string    `json:"repository"`
	RepositoryID      int64     `json:"repository_id"`
	TargetBranch      string    `json:"target_branch,omitempty"`
	Model             string    `json:"model,omitempty"`
	AllowedPaths      []string  `json:"allowed_paths,omitempty"`
	IncludedUsageOnly bool      `json:"included_usage_only"`
	ExpiresAt         time.Time `json:"expires_at"`
	Expired           bool      `json:"expired"`
	AttemptsUsed      int       `json:"attempts_used"`
	AttemptLimit      int       `json:"attempt_limit"`
	AttemptsRemaining int       `json:"attempts_remaining"`
	Exhausted         bool      `json:"exhausted"`
	BlockedReasons    []string  `json:"blocked_reasons,omitempty"`
	MaxTaskSeconds    *int      `json:"max_task_seconds,omitempty"`
	MaxInferenceReqs  *int      `json:"max_inference_requests,omitempty"`
}

type standingRenewResult struct {
	Project               string    `json:"project"`
	DryRun                bool      `json:"dry_run"`
	ProfilePath           string    `json:"profile_path"`
	PolicyPath            string    `json:"standing_policy"`
	Repository            string    `json:"repository"`
	RepositoryID          int64     `json:"repository_id"`
	TargetBranch          string    `json:"target_branch,omitempty"`
	Model                 string    `json:"model"`
	AllowedPaths          []string  `json:"allowed_paths,omitempty"`
	IncludedUsageOnly     bool      `json:"included_usage_only"`
	AttemptsUsed          int       `json:"attempts_used"`
	PreviousAttemptLimit  int       `json:"previous_attempt_limit"`
	NewAttemptLimit       int       `json:"new_attempt_limit"`
	PreviousRemaining     int       `json:"previous_attempts_remaining"`
	NewRemaining          int       `json:"new_attempts_remaining"`
	PreviousExpiresAt     time.Time `json:"previous_expires_at"`
	NewExpiresAt          time.Time `json:"new_expires_at"`
	PreviousPolicySHA256  string    `json:"previous_policy_sha256"`
	NewPolicySHA256       string    `json:"new_policy_sha256"`
	PreviousProfileSHA256 string    `json:"previous_profile_sha256"`
	NewProfileSHA256      string    `json:"new_profile_sha256"`
	DaemonRegistered      bool      `json:"daemon_registered"`
	ProjectPaused         bool      `json:"project_paused"`
}

type standingRenewOptions struct {
	stateDir    string
	project     string
	extend      time.Duration
	expires     string
	addAttempts int
	dryRun      bool
	format      string
	jsonOutput  bool
}

// atomicWriteError distinguishes pre-replacement failures (destination was not
// replaced) from post-rename parent-directory sync failures (destination WAS
// replaced on disk, but directory entry durability could not be confirmed).
type atomicWriteError struct {
	Replaced bool
	Err      error
}

func (e *atomicWriteError) Error() string { return e.Err.Error() }
func (e *atomicWriteError) Unwrap() error { return e.Err }

type atomicWriteHooks struct {
	beforeRename func(dest string, attempt int) error
	afterRename  func(dest string, attempt int) error
}

type standingRenewDeps struct {
	now            func() time.Time
	confirm        func(summary, expected string) (bool, error)
	afterPause     func() error
	beforeRegister func() error
	writeHooks     *atomicWriteHooks
	writeCounts    map[string]int
}

func runStanding(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: basecamp standing {inspect|renew} [flags] <project>")
	}
	if args[0] == "-h" || args[0] == "-help" || args[0] == "--help" {
		fmt.Fprintln(os.Stderr, "usage: basecamp standing inspect [-state DIR] [-json|-format auto|text|json] <project>")
		fmt.Fprintln(os.Stderr, "       basecamp standing renew   [-state DIR] [-extend DURATION | -expires RFC3339] [-add-attempts N] [-dry-run] [-json|-format auto|text|json] <project>")
		return flag.ErrHelp
	}
	sub := args[0]
	rest := args[1:]
	var preState string
	if strings.HasPrefix(sub, "-") {
		fs := flag.NewFlagSet("basecamp standing", flag.ContinueOnError)
		fs.StringVar(&preState, "state", "", "absolute private daemon state directory")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return errors.New("usage: basecamp standing {inspect|renew} [flags] <project>")
		}
		sub = fs.Arg(0)
		rest = fs.Args()[1:]
	}
	switch sub {
	case "inspect":
		return runStandingInspect(preState, rest)
	case "renew":
		return runStandingRenewCLI(ctx, preState, rest)
	default:
		return errors.New("usage: basecamp standing {inspect|renew} [flags] <project>")
	}
}

func runStandingInspect(preState string, args []string) error {
	var stateDir, format string
	var jsonOut bool
	stateDir = preState
	format = "auto"

	parse := func(in []string) ([]string, error) {
		fs := flag.NewFlagSet("basecamp standing inspect", flag.ContinueOnError)
		fs.StringVar(&stateDir, "state", stateDir, "absolute private daemon state directory")
		fs.StringVar(&format, "format", format, "output format: auto, text, or json")
		fs.BoolVar(&jsonOut, "json", jsonOut, "emit machine-readable JSON")
		if err := fs.Parse(in); err != nil {
			return nil, err
		}
		return fs.Args(), nil
	}
	pos, err := parse(args)
	if err != nil {
		return err
	}
	for i := 0; i < len(pos); i++ {
		if strings.HasPrefix(pos[i], "-") {
			tail, err := parse(pos[i:])
			if err != nil {
				return err
			}
			pos = append(pos[:i], tail...)
			break
		}
	}
	if len(pos) != 1 || !control.ValidID(pos[0]) {
		return errors.New("usage: basecamp standing inspect [-state DIR] [-json|-format auto|text|json] <project>")
	}
	project := pos[0]
	if jsonOut {
		if format != "auto" && format != "json" {
			return errors.New("cannot combine -json with -format text")
		}
		format = "json"
	}
	if format != "auto" && format != "text" && format != "json" {
		return fmt.Errorf("invalid -format %q (expected auto, text, or json)", format)
	}
	dir, _ := resolveControlStateDir(stateDir)
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("expected a clean absolute control state path (pass -state or set BASECAMP_STATE)")
	}
	res, err := inspectStandingProject(dir, project, time.Now().UTC())
	if err != nil {
		return err
	}
	if !useTextOutput(format, os.Stdout) {
		raw, err := json.Marshal(res)
		if err != nil {
			return err
		}
		return writeIndentedJSON(os.Stdout, raw)
	}
	return formatStandingInspectText(os.Stdout, res, time.Now().UTC())
}

func runStandingRenewCLI(ctx context.Context, preState string, args []string) error {
	opts := standingRenewOptions{
		stateDir: preState,
		format:   "auto",
	}
	parse := func(in []string) ([]string, error) {
		fs := flag.NewFlagSet("basecamp standing renew", flag.ContinueOnError)
		fs.StringVar(&opts.stateDir, "state", opts.stateDir, "absolute private daemon state directory")
		fs.DurationVar(&opts.extend, "extend", opts.extend, "extend expiry by this positive duration from now (for example 24h)")
		fs.StringVar(&opts.expires, "expires", opts.expires, "explicit future UTC RFC3339 expiry timestamp")
		fs.IntVar(&opts.addAttempts, "add-attempts", opts.addAttempts, "additional attempts to authorize on top of existing allowance/ledger")
		fs.BoolVar(&opts.dryRun, "dry-run", opts.dryRun, "preview the renewal plan without prompting or modifying files")
		fs.StringVar(&opts.format, "format", opts.format, "output format: auto, text, or json")
		fs.BoolVar(&opts.jsonOutput, "json", opts.jsonOutput, "emit machine-readable JSON")
		if err := fs.Parse(in); err != nil {
			return nil, err
		}
		return fs.Args(), nil
	}
	pos, err := parse(args)
	if err != nil {
		return err
	}
	for i := 0; i < len(pos); i++ {
		if strings.HasPrefix(pos[i], "-") {
			tail, err := parse(pos[i:])
			if err != nil {
				return err
			}
			pos = append(pos[:i], tail...)
			break
		}
	}
	if len(pos) != 1 || !control.ValidID(pos[0]) {
		return errors.New("usage: basecamp standing renew [-state DIR] [-extend DURATION | -expires RFC3339] [-add-attempts N] [-dry-run] <project>")
	}
	opts.project = pos[0]
	if opts.jsonOutput {
		if opts.format != "auto" && opts.format != "json" {
			return errors.New("cannot combine -json with -format text")
		}
		opts.format = "json"
	}
	if opts.format != "auto" && opts.format != "text" && opts.format != "json" {
		return fmt.Errorf("invalid -format %q (expected auto, text, or json)", opts.format)
	}
	explicitState := opts.stateDir
	dir, source := resolveControlStateDir(opts.stateDir)
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("expected a clean absolute control state path (pass -state or set BASECAMP_STATE)")
	}
	opts.stateDir = dir
	op := detectOperatorCommands(explicitState, dir, source)
	res, err := executeStandingRenew(ctx, opts, standingRenewDeps{})
	if err != nil {
		return errors.New(op.adaptHint(err.Error()))
	}
	if !useTextOutput(opts.format, os.Stdout) {
		raw, err := json.Marshal(res)
		if err != nil {
			return err
		}
		return writeIndentedJSON(os.Stdout, raw)
	}
	return formatStandingRenewText(os.Stdout, res, op)
}

func inspectStandingProject(stateDir, project string, now time.Time) (standingInspectResult, error) {
	if os.Geteuid() == 0 {
		return standingInspectResult{}, errors.New("standing authorization requires an unprivileged host user")
	}
	if !control.ValidID(project) {
		return standingInspectResult{}, errors.New("invalid project ID")
	}
	profilesDir := filepath.Join(stateDir, "profiles")
	if err := checkStrictPrivateDir(profilesDir); err != nil {
		return standingInspectResult{}, fmt.Errorf("profiles directory %q: %w", profilesDir, err)
	}
	profilePath := filepath.Join(profilesDir, project+".json")
	grant, profileDigest, _, err := readStrictProjectGrant(profilePath)
	if err != nil {
		return standingInspectResult{}, err
	}
	if grant.Mode != "standing" {
		return standingInspectResult{}, fmt.Errorf("project %q uses mode %q, not standing authorization", project, grant.Mode)
	}
	policyDir, err := standingDir(grant.Policy)
	if err != nil {
		return standingInspectResult{}, err
	}
	if err := secretstore.CheckNoACLPath(policyDir); err != nil {
		return standingInspectResult{}, fmt.Errorf("standing policy directory has unexpected ACL: %w", err)
	}
	policy, _, err := readStrictStandingPolicy(grant.Policy, policyDir)
	if err != nil {
		return standingInspectResult{}, err
	}
	used, err := countAttempts(policyDir)
	if err != nil {
		return standingInspectResult{}, errors.New("standing attempt ledger is unavailable")
	}
	res := standingInspectResult{
		Project:           project,
		ProfilePath:       profilePath,
		ProfileSHA256:     profileDigest,
		PolicyPath:        grant.Policy,
		PinnedSHA256:      grant.SHA256,
		ActualSHA256:      policy.policyDigest,
		DigestMatch:       policy.policyDigest == grant.SHA256,
		Repository:        policy.Repository,
		RepositoryID:      policy.RepositoryID,
		TargetBranch:      policy.TargetBranch,
		Model:             policy.Subscription.Model,
		AllowedPaths:      slices.Clone(policy.AllowedPaths),
		IncludedUsageOnly: policy.IncludedUsageOnly,
		ExpiresAt:         policy.ExpiresAt.UTC(),
		Expired:           !now.Before(policy.ExpiresAt),
		AttemptsUsed:      used,
		AttemptLimit:      policy.MaxAttempts,
		AttemptsRemaining: max(0, policy.MaxAttempts-used),
		Exhausted:         used >= policy.MaxAttempts,
		MaxTaskSeconds:    policy.MaxTaskSeconds,
		MaxInferenceReqs:  policy.MaxInferenceRequests,
	}
	if !res.DigestMatch {
		res.BlockedReasons = append(res.BlockedReasons, control.ReasonStandingPolicyModified)
	}
	res.BlockedReasons = append(res.BlockedReasons, policy.authorizationBlockReasons(now, used, true)...)
	return res, nil
}

func executeStandingRenew(ctx context.Context, opts standingRenewOptions, deps standingRenewDeps) (standingRenewResult, error) {
	if os.Geteuid() == 0 {
		return standingRenewResult{}, errors.New("standing authorization renewal requires an unprivileged host user")
	}
	if !control.ValidID(opts.project) {
		return standingRenewResult{}, errors.New("invalid project ID")
	}
	if opts.extend < 0 || opts.addAttempts < 0 {
		return standingRenewResult{}, errors.New("renewal duration and attempt increment must be non-negative")
	}
	if opts.extend > 0 && opts.expires != "" {
		return standingRenewResult{}, errors.New("specify either -extend or -expires, not both")
	}
	if opts.extend == 0 && opts.expires == "" && opts.addAttempts == 0 {
		return standingRenewResult{}, errors.New("specify at least one of -extend, -expires, or -add-attempts")
	}
	nowFn := deps.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	if deps.writeCounts == nil {
		deps.writeCounts = make(map[string]int)
	}

	profilesDir := filepath.Join(opts.stateDir, "profiles")
	if err := checkStrictPrivateDir(profilesDir); err != nil {
		return standingRenewResult{}, fmt.Errorf("profiles directory %q: %w", profilesDir, err)
	}
	profilePath := filepath.Join(profilesDir, opts.project+".json")
	grant, origProfileDigest, _, err := readStrictProjectGrant(profilePath)
	if err != nil {
		return standingRenewResult{}, err
	}
	if grant.Mode != "standing" {
		return standingRenewResult{}, fmt.Errorf("project %q uses mode %q; only standing projects can be renewed", opts.project, grant.Mode)
	}
	policyDir, err := standingDir(grant.Policy)
	if err != nil {
		return standingRenewResult{}, err
	}
	if err := secretstore.CheckNoACLPath(policyDir); err != nil {
		return standingRenewResult{}, fmt.Errorf("standing policy directory has unexpected ACL: %w", err)
	}
	lock, err := lockUnattended(policyDir)
	if err != nil {
		return standingRenewResult{}, err
	}
	defer lock.Close()

	if !opts.dryRun {
		_ = cleanupRenewTempFiles(policyDir)
		_ = cleanupRenewTempFiles(profilesDir)
	}

	policy, origPolicyBytes, err := readStrictStandingPolicy(grant.Policy, policyDir)
	if err != nil {
		return standingRenewResult{}, err
	}
	if policy.policyDigest != grant.SHA256 {
		return standingRenewResult{}, errors.New("standing policy on disk does not match the SHA-256 pinned in the project profile; inspect unexpected modifications before renewing")
	}
	if !policy.IncludedUsageOnly {
		return standingRenewResult{}, errors.New("standing policy must attest included_usage_only: true before renewal")
	}
	if err := siwc.ValidateModelSlug(policy.Subscription.Model); err != nil {
		return standingRenewResult{}, errors.New("standing policy must configure a valid subscription.model before renewal (run 'basecamp subscription -policy <file> models')")
	}
	if (policy.MaxTaskSeconds != nil && *policy.MaxTaskSeconds <= 0) ||
		(policy.MaxInferenceRequests != nil && *policy.MaxInferenceRequests <= 0) {
		return standingRenewResult{}, errors.New("standing policy optional limits must be positive integers when set")
	}

	used, err := countAttempts(policyDir)
	if err != nil {
		return standingRenewResult{}, errors.New("standing attempt ledger is unavailable")
	}

	newExpires := policy.ExpiresAt.UTC()
	if opts.extend > 0 {
		newExpires = now.Add(opts.extend).Truncate(time.Second)
	} else if opts.expires != "" {
		parsed, err := time.Parse(time.RFC3339, opts.expires)
		if err != nil {
			return standingRenewResult{}, fmt.Errorf("invalid -expires timestamp (expected RFC3339, for example 2026-12-10T00:00:00Z): %w", err)
		}
		newExpires = parsed.UTC()
	}
	if !now.Before(newExpires) {
		return standingRenewResult{}, fmt.Errorf("resulting expiry %s is not in the future; pass -extend or a future -expires timestamp", newExpires.Format(time.RFC3339))
	}

	newMaxAttempts := policy.MaxAttempts
	if opts.addAttempts > 0 {
		base := max(policy.MaxAttempts, used)
		newMaxAttempts = base + opts.addAttempts
	}
	if newMaxAttempts < 1 || newMaxAttempts > 100 {
		return standingRenewResult{}, fmt.Errorf("resulting max_attempts (%d) must be between 1 and 100 (cumulative attempts used: %d)", newMaxAttempts, used)
	}
	if newMaxAttempts <= used {
		return standingRenewResult{}, fmt.Errorf("resulting allowance still has 0 attempts remaining (%d/%d used); pass -add-attempts to authorize additional attempts", used, newMaxAttempts)
	}

	// Pre-confirmation check: refuse active jobs or profile pin drift before prompting.
	daemonRegistered, wasPaused, err := inspectDaemonBeforeRenew(ctx, opts.stateDir, opts.project, origProfileDigest)
	if err != nil {
		return standingRenewResult{}, err
	}

	updatedPolicy := policy
	updatedPolicy.ExpiresAt = newExpires
	updatedPolicy.MaxAttempts = newMaxAttempts
	if updatedPolicy.Subscription.StoreDir == filepath.Join(policyDir, "siwc") && !policyHasExplicitStoreDir(origPolicyBytes) {
		updatedPolicy.Subscription.StoreDir = ""
	}
	if reasons := updatedPolicy.authorizationBlockReasons(now, used, true); len(reasons) > 0 {
		return standingRenewResult{}, fmt.Errorf("renewed standing policy would still be invalid (%s)", strings.Join(reasons, ", "))
	}
	newPolicyBytes, err := marshalPrettyJSON(updatedPolicy)
	if err != nil {
		return standingRenewResult{}, err
	}
	newPolicyDigest := fmt.Sprintf("%x", sha256.Sum256(newPolicyBytes))

	updatedGrant := grant
	updatedGrant.SHA256 = newPolicyDigest
	newProfileBytes, err := marshalPrettyJSON(updatedGrant)
	if err != nil {
		return standingRenewResult{}, err
	}
	newProfileDigest := fmt.Sprintf("%x", sha256.Sum256(newProfileBytes))

	res := standingRenewResult{
		Project:               opts.project,
		DryRun:                opts.dryRun,
		ProfilePath:           profilePath,
		PolicyPath:            grant.Policy,
		Repository:            policy.Repository,
		RepositoryID:          policy.RepositoryID,
		TargetBranch:          policy.TargetBranch,
		Model:                 policy.Subscription.Model,
		AllowedPaths:          slices.Clone(policy.AllowedPaths),
		IncludedUsageOnly:     policy.IncludedUsageOnly,
		AttemptsUsed:          used,
		PreviousAttemptLimit:  policy.MaxAttempts,
		NewAttemptLimit:       newMaxAttempts,
		PreviousRemaining:     max(0, policy.MaxAttempts-used),
		NewRemaining:          max(0, newMaxAttempts-used),
		PreviousExpiresAt:     policy.ExpiresAt.UTC(),
		NewExpiresAt:          newExpires,
		PreviousPolicySHA256:  policy.policyDigest,
		NewPolicySHA256:       newPolicyDigest,
		PreviousProfileSHA256: origProfileDigest,
		NewProfileSHA256:      newProfileDigest,
		DaemonRegistered:      daemonRegistered,
		ProjectPaused:         wasPaused,
	}

	if opts.dryRun {
		return res, nil
	}

	summary := formatStandingRenewApprovalSummary(res)
	expectedPhrase := "renew " + opts.project
	confirmFn := deps.confirm
	if confirmFn == nil {
		confirmFn = promptOwnerRenewConfirmation
	}
	approved, err := confirmFn(summary, expectedPhrase)
	if err != nil {
		return standingRenewResult{}, err
	}
	if !approved {
		return standingRenewResult{}, errors.New("standing authorization renewal canceled; no files were modified")
	}

	// Post-confirmation revalidation: re-verify expiry, disk digests, cumulative
	// attempt ledger, daemon registration, paused state, and active jobs before
	// pausing or modifying any file.
	revalidateDisk := func() error {
		postNow := nowFn().UTC()
		if !postNow.Before(newExpires) {
			return fmt.Errorf("approved expiry %s is no longer in the future; aborting without modifying files", newExpires.Format(time.RFC3339))
		}
		postGrant, postProfileDigest, _, err := readStrictProjectGrant(profilePath)
		if err != nil {
			return fmt.Errorf("project profile became unreadable during confirmation: %w", err)
		}
		if postProfileDigest != origProfileDigest || postGrant != grant {
			return errors.New("project profile changed during confirmation; aborting without modifying files")
		}
		postPolicy, _, err := readStrictStandingPolicy(grant.Policy, policyDir)
		if err != nil {
			return fmt.Errorf("standing policy became unreadable during confirmation: %w", err)
		}
		if postPolicy.policyDigest != policy.policyDigest {
			return errors.New("standing policy changed during confirmation; aborting without modifying files")
		}
		postUsed, err := countAttempts(policyDir)
		if err != nil {
			return errors.New("standing attempt ledger became unavailable during confirmation")
		}
		if postUsed != used {
			return fmt.Errorf("standing attempt ledger changed during confirmation (%d -> %d); aborting without modifying files", used, postUsed)
		}
		if reasons := updatedPolicy.authorizationBlockReasons(postNow, postUsed, true); len(reasons) > 0 {
			return fmt.Errorf("renewed authorization is no longer valid after confirmation (%s); aborting without modifying files", strings.Join(reasons, ", "))
		}
		return nil
	}

	if err := revalidateDisk(); err != nil {
		return standingRenewResult{}, err
	}

	postRegistered, postPaused, err := inspectDaemonBeforeRenew(ctx, opts.stateDir, opts.project, origProfileDigest)
	if err != nil {
		return standingRenewResult{}, err
	}
	if postRegistered != daemonRegistered {
		return standingRenewResult{}, fmt.Errorf("daemon registration state for project %q changed during confirmation; aborting without modifying files", opts.project)
	}
	if daemonRegistered && postPaused != wasPaused {
		if postPaused {
			return standingRenewResult{}, fmt.Errorf("project %q was paused independently during confirmation; aborting without modifying files and leaving project paused", opts.project)
		}
		return standingRenewResult{}, fmt.Errorf("project %q was resumed independently during confirmation; aborting without modifying files", opts.project)
	}

	// Ensure the project is paused before touching authorization files, and
	// never automatically resume it afterward: resuming is always an explicit
	// owner action so renewal cannot override an independent pause.
	pausedByRenew := false
	if daemonRegistered && !wasPaused {
		if _, err := control.Request(ctx, opts.stateDir, "POST", "/projects/"+opts.project+"/pause", nil); err != nil {
			return standingRenewResult{}, fmt.Errorf("could not pause project %q before renewal: %w", opts.project, err)
		}
		pausedByRenew = true
	}
	if deps.afterPause != nil {
		if err := deps.afterPause(); err != nil {
			return standingRenewResult{}, err
		}
	}
	// Immediately before writing authorization files, revalidate daemon state
	// (including projects that were already paused before renewal): the project
	// must still be registered with the approved profile pin, remain paused, and
	// have zero active or queued jobs.
	if daemonRegistered {
		finalRegistered, finalPaused, err := inspectDaemonBeforeRenew(ctx, opts.stateDir, opts.project, origProfileDigest)
		if err != nil {
			if pausedByRenew {
				return standingRenewResult{}, fmt.Errorf("%w; no files were modified (project %q remains paused to prevent admissions)", err, opts.project)
			}
			return standingRenewResult{}, fmt.Errorf("%w; no files were modified", err)
		}
		if !finalRegistered {
			return standingRenewResult{}, fmt.Errorf("project %q is no longer registered on the daemon before authorization files were written; aborting without modifying files", opts.project)
		}
		if !finalPaused {
			return standingRenewResult{}, fmt.Errorf("project %q was resumed concurrently before authorization files were written; aborting without modifying files", opts.project)
		}
	}
	if err := revalidateDisk(); err != nil {
		if pausedByRenew {
			return standingRenewResult{}, fmt.Errorf("%w (project %q remains paused)", err, opts.project)
		}
		return standingRenewResult{}, err
	}

	writeFile := func(dest string, data []byte) error {
		deps.writeCounts[dest]++
		return writePrivateFileAtomicWithHooks(dest, data, deps.writeHooks, deps.writeCounts[dest])
	}

	if err := writeFile(grant.Policy, newPolicyBytes); err != nil {
		var awErr *atomicWriteError
		if errors.As(err, &awErr) && awErr.Replaced {
			return standingRenewResult{}, fmt.Errorf(
				"standing policy %q was replaced on disk, but parent directory sync failed (durability unconfirmed: %w); project profile was not updated, so the daemon fails closed on policy SHA-256 mismatch (project %q remains paused if paused) until you inspect with 'basecamp standing inspect %s' and reconcile",
				grant.Policy, awErr.Err, opts.project, opts.project,
			)
		}
		if pausedByRenew {
			return standingRenewResult{}, fmt.Errorf("failed before replacing standing policy (destination was not replaced; project %q remains paused): %w", opts.project, err)
		}
		return standingRenewResult{}, fmt.Errorf("failed before replacing standing policy (destination was not replaced): %w", err)
	}

	if err := writeFile(profilePath, newProfileBytes); err != nil {
		var awErr *atomicWriteError
		if errors.As(err, &awErr) && awErr.Replaced {
			// Both policy.json and profiles/<project>.json were replaced on disk.
			// Do NOT roll back policy.json (which would introduce a mismatch) and do
			// NOT re-register or resume: state.json still pins the prior profile digest,
			// so the daemon fails closed on profile_modified until verified.
			return standingRenewResult{}, fmt.Errorf(
				"project profile %q was replaced on disk after policy update, but parent directory sync failed (durability unconfirmed: %w); daemon was not re-registered and remains fail-closed (profile_modified / paused) until you inspect with 'basecamp standing inspect %s' and run 'basecamp project register %s'",
				profilePath, awErr.Err, opts.project, opts.project,
			)
		}
		// Profile was NOT replaced on disk; attempt best-effort rollback of policy.json
		// back to origPolicyBytes without making false claims if rollback itself fails.
		rbErr := writeFile(grant.Policy, origPolicyBytes)
		if rbErr == nil {
			if pausedByRenew {
				return standingRenewResult{}, fmt.Errorf("failed before replacing project profile (%w); rolled back standing policy to original digest (project %q remains paused)", err, opts.project)
			}
			return standingRenewResult{}, fmt.Errorf("failed before replacing project profile (%w); rolled back standing policy to original digest", err)
		}
		var rbAW *atomicWriteError
		if errors.As(rbErr, &rbAW) && rbAW.Replaced {
			return standingRenewResult{}, fmt.Errorf(
				"failed before replacing project profile (%v); rollback replaced standing policy on disk, but parent directory sync failed (durability unconfirmed: %v); inspect with 'basecamp standing inspect %s' before resuming",
				err, rbAW.Err, opts.project,
			)
		}
		return standingRenewResult{}, fmt.Errorf(
			"failed before replacing project profile (%v) and standing policy rollback failed before replacement (%v); standing policy on disk contains updated bytes while project profile still pins the previous SHA-256, so the daemon fails closed on standing_policy_modified until you inspect with 'basecamp standing inspect %s' and reconcile",
			err, rbErr, opts.project,
		)
	}

	if daemonRegistered {
		if deps.beforeRegister != nil {
			if err := deps.beforeRegister(); err != nil {
				return standingRenewResult{}, err
			}
		}
		if _, err := control.Request(ctx, opts.stateDir, "POST", "/projects", map[string]string{"id": opts.project}); err != nil {
			return standingRenewResult{}, fmt.Errorf(
				"updated standing policy and project profile, but daemon re-registration failed (%w); daemon remains fail-closed on profile_modified until you verify state and run 'basecamp project register %s'",
				err, opts.project,
			)
		}
		// Always leave registered projects paused after renewal; explicit owner
		// resume is required so renewal never overrides an independent pause.
		res.ProjectPaused = true
	}
	return res, nil
}

func inspectDaemonBeforeRenew(ctx context.Context, stateDir, project, profileDigest string) (registered bool, paused bool, err error) {
	if sockErr := control.SafeSocket(stateDir); sockErr != nil {
		if errors.Is(sockErr, os.ErrNotExist) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("unsafe control socket at %q: %w", stateDir, sockErr)
	}
	raw, err := control.Request(ctx, stateDir, "GET", "/projects/"+project, nil)
	if err != nil {
		var apiErr *control.APIError
		if errors.As(err, &apiErr) && apiErr.Code == control.ErrCodeProjectNotFound {
			return false, false, nil
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("could not inspect project %q on running daemon before renewal: %w", project, err)
	}
	var pv control.ProjectView
	if err := json.Unmarshal(raw, &pv); err != nil {
		return false, false, err
	}
	if pv.Pin != "" && pv.Pin != profileDigest {
		return false, false, fmt.Errorf("project profile on disk does not match the daemon's registered pin; inspect %q before renewing", project)
	}
	if err := checkNoActiveDaemonJobs(ctx, stateDir, project); err != nil {
		return false, false, err
	}
	return true, pv.Paused, nil
}

func checkNoActiveDaemonJobs(ctx context.Context, stateDir, project string) error {
	jobsRaw, err := control.Request(ctx, stateDir, "GET", "/projects/"+project+"/jobs", nil)
	if err != nil {
		return fmt.Errorf("could not inspect jobs for project %q before renewal: %w", project, err)
	}
	var jobs []control.Job
	if err := json.Unmarshal(jobsRaw, &jobs); err != nil {
		return err
	}
	for _, j := range jobs {
		switch j.Status {
		case control.Queued, control.Checking, control.Running, control.Canceling:
			return fmt.Errorf("project %q has active or queued job %s (%s); wait for completion or cancel it before renewing", project, j.ID, j.Status)
		}
	}
	return nil
}

func promptOwnerRenewConfirmation(summary, expected string) (bool, error) {
	var in io.Reader
	var out io.Writer
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		defer tty.Close()
		in, out = tty, tty
	} else if isTerminal(os.Stdin) && isTerminal(os.Stderr) {
		in, out = os.Stdin, os.Stderr
	} else {
		return false, errors.New("standing authorization renewal requires an interactive owner terminal for explicit approval")
	}
	if _, err := fmt.Fprint(out, summary); err != nil {
		return false, err
	}
	if _, err := fmt.Fprintf(out, "\nType %q to approve this renewal (anything else cancels): ", expected); err != nil {
		return false, err
	}
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return strings.TrimSpace(line) == expected, nil
}

func checkStrictPrivateDir(path string) error {
	if err := control.PrivateDir(path); err != nil {
		return err
	}
	return secretstore.CheckNoACLPath(path)
}

func readStrictProjectGrant(path string) (projectGrant, string, []byte, error) {
	var grant projectGrant
	f, err := openPrivate(path, os.O_RDONLY)
	if err != nil {
		return grant, "", nil, fmt.Errorf("project profile %q must be an owner-only regular file (mode 0600, no symlinks): %w", path, err)
	}
	defer f.Close()
	if err := secretstore.CheckNoACLFD(f.Fd()); err != nil {
		return grant, "", nil, fmt.Errorf("project profile %q has unexpected ACL: %w", path, err)
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || len(data) > 4096 || dec.Decode(&grant) != nil || dec.Decode(new(any)) != io.EOF {
		return grant, "", nil, errors.New("invalid project profile JSON")
	}
	if grant.Mode == "standing" && (!filepath.IsAbs(grant.Policy) || !hexDigest(grant.SHA256, 64)) {
		return grant, "", nil, errors.New("standing project profile requires an absolute standing_policy and 64-hex standing_sha256")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	return grant, digest, data, nil
}

func readStrictStandingPolicy(path, dir string) (standingPolicy, []byte, error) {
	var p standingPolicy
	f, err := openPrivate(path, os.O_RDONLY)
	if err != nil {
		return p, nil, fmt.Errorf("standing policy %q must be an owner-only regular file (mode 0600, no symlinks): %w", path, err)
	}
	defer f.Close()
	if err := secretstore.CheckNoACLFD(f.Fd()); err != nil {
		return p, nil, fmt.Errorf("standing policy %q has unexpected ACL: %w", path, err)
	}
	data, err := io.ReadAll(io.LimitReader(f, 16<<10+1))
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || len(data) > 16<<10 || dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF {
		return p, nil, errors.New("invalid standing policy JSON")
	}
	p.policyDigest = fmt.Sprintf("%x", sha256.Sum256(data))
	if p.Subscription.StoreDir == "" {
		p.Subscription.StoreDir = filepath.Join(dir, "siwc")
	}
	return p, data, nil
}

func policyHasExplicitStoreDir(raw []byte) bool {
	var probe struct {
		Subscription struct {
			StoreDir string `json:"store_dir"`
		} `json:"subscription"`
	}
	return json.Unmarshal(raw, &probe) == nil && probe.Subscription.StoreDir != ""
}

func marshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

const renewTempPrefix = ".basecamp-renew-"
const renewTempSuffix = ".tmp"

func cleanupRenewTempFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, renewTempPrefix) || !strings.HasSuffix(name, renewTempSuffix) {
			continue
		}
		p := filepath.Join(dir, name)
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		_ = os.Remove(p)
	}
	return nil
}

func checkPrivateOwnedFile(info os.FileInfo, uid uint32, wantDir bool, wantPerm os.FileMode) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("symlink is not allowed")
	}
	if wantDir {
		if !info.IsDir() {
			return errors.New("expected directory")
		}
	} else if !info.Mode().IsRegular() {
		return errors.New("expected regular file")
	}
	got, _, ok := secretstore.StatOwner(info)
	if !ok || got.UID != uid {
		return errors.New("unexpected file owner")
	}
	if info.Mode()&secretstore.PermMask != wantPerm {
		return fmt.Errorf("expected mode %04o", wantPerm)
	}
	return nil
}

func writePrivateFileAtomicWithHooks(dest string, data []byte, hooks *atomicWriteHooks, attempt int) error {
	preErr := func(err error) error { return &atomicWriteError{Replaced: false, Err: err} }
	postErr := func(err error) error { return &atomicWriteError{Replaced: true, Err: err} }

	owner, err := secretstore.CurrentOwner()
	if err != nil {
		return preErr(err)
	}
	dir := filepath.Dir(dest)
	dirFile, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return preErr(err)
	}
	defer dirFile.Close()
	dirInfo, err := dirFile.Stat()
	if err != nil {
		return preErr(err)
	}
	if err := checkPrivateOwnedFile(dirInfo, owner.UID, true, secretstore.DirPerm); err != nil {
		return preErr(err)
	}
	if err := secretstore.CheckNoACLFD(dirFile.Fd()); err != nil {
		return preErr(err)
	}
	if info, err := os.Lstat(dest); err == nil {
		if err := checkPrivateOwnedFile(info, owner.UID, false, secretstore.FilePerm); err != nil {
			return preErr(err)
		}
		if err := secretstore.CheckNoACLPath(dest); err != nil {
			return preErr(err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return preErr(err)
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return preErr(err)
	}
	tmpPath := filepath.Join(dir, renewTempPrefix+hex.EncodeToString(nonce[:])+renewTempSuffix)
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, secretstore.FilePerm)
	if err != nil {
		return preErr(err)
	}
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if info, err := f.Stat(); err != nil {
		_ = f.Close()
		return preErr(err)
	} else if err := checkPrivateOwnedFile(info, owner.UID, false, secretstore.FilePerm); err != nil {
		_ = f.Close()
		return preErr(err)
	} else if err := secretstore.CheckNoACLFD(f.Fd()); err != nil {
		_ = f.Close()
		return preErr(err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return preErr(err)
	}
	if err := secretstore.SyncFile(f); err != nil {
		_ = f.Close()
		return preErr(err)
	}
	if err := f.Close(); err != nil {
		return preErr(err)
	}
	if hooks != nil && hooks.beforeRename != nil {
		if err := hooks.beforeRename(dest, attempt); err != nil {
			return preErr(err)
		}
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return preErr(err)
	}
	removeTmp = false
	if hooks != nil && hooks.afterRename != nil {
		if err := hooks.afterRename(dest, attempt); err != nil {
			return postErr(err)
		}
	}
	if err := secretstore.SyncFile(dirFile); err != nil {
		return postErr(err)
	}
	return nil
}

func formatStandingInspectText(w io.Writer, res standingInspectResult, now time.Time) error {
	fmt.Fprintf(w, "Standing authorization: %s\n", res.Project)
	fmt.Fprintf(w, "  repository:     %s (id %d)\n", res.Repository, res.RepositoryID)
	target := res.TargetBranch
	if target == "" {
		target = "(repository default branch)"
	}
	fmt.Fprintf(w, "  target branch:  %s\n", target)
	model := res.Model
	if model == "" {
		model = "(not configured)"
	}
	fmt.Fprintf(w, "  model:          %s\n", model)
	fmt.Fprintf(w, "  policy:         %s\n", res.PolicyPath)
	fmt.Fprintf(w, "  profile:        %s\n", res.ProfilePath)
	digestStatus := "pinned (match)"
	if !res.DigestMatch {
		digestStatus = fmt.Sprintf("MISMATCH (pinned %s..., actual %s...)", res.PinnedSHA256[:12], res.ActualSHA256[:12])
	}
	fmt.Fprintf(w, "  policy digest:  %s\n", digestStatus)
	if len(res.AllowedPaths) > 0 {
		fmt.Fprintf(w, "  allowed paths:  %s\n", strings.Join(res.AllowedPaths, ", "))
	}
	fmt.Fprintf(w, "  included only:  %t\n", res.IncludedUsageOnly)
	fmt.Fprintf(w, "  attempts:       %d/%d used (%d remaining; cumulative ledger)\n", res.AttemptsUsed, res.AttemptLimit, res.AttemptsRemaining)
	fmt.Fprintf(w, "  expires:        %s\n", formatExpiryLong(res.ExpiresAt, now))
	fmt.Fprintf(w, "  limits:         %s\n", formatBudgetSummary(control.Budget{
		MaxTaskSeconds:       res.MaxTaskSeconds,
		MaxInferenceRequests: res.MaxInferenceReqs,
	}))
	if len(res.BlockedReasons) > 0 {
		fmt.Fprintf(w, "  blocked:        %s\n", strings.Join(res.BlockedReasons, ", "))
	} else {
		fmt.Fprintf(w, "  status:         valid\n")
	}
	return nil
}

func formatStandingRenewApprovalSummary(res standingRenewResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\nStanding authorization renewal summary for project %q\n", res.Project)
	fmt.Fprintf(&b, "  policy:         %s\n", res.PolicyPath)
	fmt.Fprintf(&b, "  profile:        %s\n", res.ProfilePath)
	fmt.Fprintf(&b, "  scope (unchanged):\n")
	target := res.TargetBranch
	if target == "" {
		target = "(repository default branch)"
	}
	fmt.Fprintf(&b, "    repository:   %s (id %d), target: %s\n", res.Repository, res.RepositoryID, target)
	fmt.Fprintf(&b, "    model:        %s, included_usage_only: %t\n", res.Model, res.IncludedUsageOnly)
	if len(res.AllowedPaths) > 0 {
		fmt.Fprintf(&b, "    allowed_paths: %s\n", strings.Join(res.AllowedPaths, ", "))
	}
	fmt.Fprintf(&b, "  ledger (unchanged, never reset or refunded):\n")
	fmt.Fprintf(&b, "    attempts used: %d\n", res.AttemptsUsed)
	fmt.Fprintf(&b, "  changes:\n")
	fmt.Fprintf(&b, "    expires_at:    %s -> %s\n", res.PreviousExpiresAt.Format(time.RFC3339), res.NewExpiresAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "    max_attempts:  %d (%d remaining) -> %d (%d remaining)\n",
		res.PreviousAttemptLimit, res.PreviousRemaining, res.NewAttemptLimit, res.NewRemaining)
	fmt.Fprintf(&b, "    policy sha256: %s... -> %s...\n", res.PreviousPolicySHA256[:12], res.NewPolicySHA256[:12])
	return b.String()
}

func formatStandingRenewText(w io.Writer, res standingRenewResult, op operatorCommands) error {
	if res.DryRun {
		fmt.Fprintf(w, "Dry run — no files were modified.")
		fmt.Fprint(w, formatStandingRenewApprovalSummary(res))
		return nil
	}
	fmt.Fprintf(w, "Renewed standing authorization for project %q\n", res.Project)
	fmt.Fprintf(w, "  expires_at:   %s\n", res.NewExpiresAt.Format(time.RFC3339))
	fmt.Fprintf(w, "  attempts:     %d/%d used (%d remaining; cumulative ledger preserved)\n",
		res.AttemptsUsed, res.NewAttemptLimit, res.NewRemaining)
	fmt.Fprintf(w, "  policy pin:   %s\n", res.NewPolicySHA256)
	if res.DaemonRegistered {
		fmt.Fprintf(w, "  daemon:       re-registered (project left paused; run '%s' when ready)\n",
			op.routine("project", "resume", res.Project))
	} else {
		fmt.Fprintf(w, "  daemon:       not running or project not yet registered; run '%s' once the daemon is running\n",
			op.routine("project", "register", res.Project))
	}
	return nil
}
