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

type standingRenewDeps struct {
	now               func() time.Time
	confirm           func(summary, expected string) (bool, error)
	beforeProfileSave func() error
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
	// Allow -state before inspect|renew as well as after.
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
	var project string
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
	project = pos[0]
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
	dir, _ := resolveControlStateDir(opts.stateDir)
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("expected a clean absolute control state path (pass -state or set BASECAMP_STATE)")
	}
	opts.stateDir = dir
	res, err := executeStandingRenew(ctx, opts, standingRenewDeps{})
	if err != nil {
		return err
	}
	if !useTextOutput(opts.format, os.Stdout) {
		raw, err := json.Marshal(res)
		if err != nil {
			return err
		}
		return writeIndentedJSON(os.Stdout, raw)
	}
	return formatStandingRenewText(os.Stdout, res)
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
	if !policy.IncludedUsageOnly {
		res.BlockedReasons = append(res.BlockedReasons, control.ReasonStandingIncludedUsageRequired)
	}
	if policy.MaxAttempts < 1 || policy.MaxAttempts > 100 {
		res.BlockedReasons = append(res.BlockedReasons, control.ReasonStandingAttemptLimitInvalid)
	}
	if (policy.MaxTaskSeconds != nil && *policy.MaxTaskSeconds <= 0) ||
		(policy.MaxInferenceRequests != nil && *policy.MaxInferenceRequests <= 0) {
		res.BlockedReasons = append(res.BlockedReasons, control.ReasonStandingLimitsInvalid)
	}
	if res.Expired {
		res.BlockedReasons = append(res.BlockedReasons, control.ReasonStandingAuthorizationExpired)
	}
	if res.Exhausted {
		res.BlockedReasons = append(res.BlockedReasons, control.ReasonStandingAllowanceExhausted)
	}
	if policy.Subscription.Model == "" {
		res.BlockedReasons = append(res.BlockedReasons, control.ReasonStandingModelMissing)
	} else if siwc.ValidateModelSlug(policy.Subscription.Model) != nil {
		res.BlockedReasons = append(res.BlockedReasons, control.ReasonStandingModelInvalid)
	}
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

	// Inspect daemon state if a control socket is running so we refuse active
	// jobs or unexpected profile drift before modifying anything on disk.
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

	// Pause the project before updating disk files so the daemon cannot admit a
	// job mid-update and can cleanly re-register once both files are pinned.
	pausedByRenew := false
	if daemonRegistered && !wasPaused {
		if _, err := control.Request(ctx, opts.stateDir, "POST", "/projects/"+opts.project+"/pause", nil); err != nil {
			return standingRenewResult{}, fmt.Errorf("could not pause project %q before renewal: %w", opts.project, err)
		}
		pausedByRenew = true
	}

	if err := writePrivateFileAtomic(grant.Policy, newPolicyBytes); err != nil {
		if pausedByRenew {
			return standingRenewResult{}, fmt.Errorf("failed to write updated standing policy (original policy unchanged; project %q remains paused): %w", opts.project, err)
		}
		return standingRenewResult{}, fmt.Errorf("failed to write updated standing policy (original policy unchanged): %w", err)
	}
	if deps.beforeProfileSave != nil {
		if err := deps.beforeProfileSave(); err != nil {
			rbErr := writePrivateFileAtomic(grant.Policy, origPolicyBytes)
			if rbErr != nil {
				return standingRenewResult{}, fmt.Errorf("interrupted before updating project profile and rollback failed (%v; rollback: %v); daemon will fail closed on policy SHA-256 mismatch until reconciled", err, rbErr)
			}
			return standingRenewResult{}, fmt.Errorf("interrupted before updating project profile (%w); rolled back standing policy to original digest", err)
		}
	}
	if err := writePrivateFileAtomic(profilePath, newProfileBytes); err != nil {
		rbErr := writePrivateFileAtomic(grant.Policy, origPolicyBytes)
		if rbErr != nil {
			return standingRenewResult{}, fmt.Errorf("failed to update project profile (%v) and failed to roll back standing policy (%v); daemon will fail closed on SHA-256 mismatch until reconciled", err, rbErr)
		}
		return standingRenewResult{}, fmt.Errorf("failed to update project profile (%w); rolled back standing policy to original digest", err)
	}

	if daemonRegistered {
		if _, err := control.Request(ctx, opts.stateDir, "POST", "/projects", map[string]string{"id": opts.project}); err != nil {
			return standingRenewResult{}, fmt.Errorf("updated standing policy and project profile, but daemon re-registration failed (%w); project remains paused and fails closed until you run 'basecamp project register %s'", err, opts.project)
		}
		if pausedByRenew {
			if _, err := control.Request(ctx, opts.stateDir, "POST", "/projects/"+opts.project+"/resume", nil); err != nil {
				res.ProjectPaused = true
				return standingRenewResult{}, fmt.Errorf("renewed and re-registered project %q, but failed to resume (%w); run 'basecamp project resume %s'", opts.project, err, opts.project)
			}
			res.ProjectPaused = false
		}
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
	jobsRaw, err := control.Request(ctx, stateDir, "GET", "/projects/"+project+"/jobs", nil)
	if err != nil {
		return false, false, fmt.Errorf("could not inspect jobs for project %q before renewal: %w", project, err)
	}
	var jobs []control.Job
	if err := json.Unmarshal(jobsRaw, &jobs); err != nil {
		return false, false, err
	}
	for _, j := range jobs {
		switch j.Status {
		case control.Queued, control.Checking, control.Running, control.Canceling:
			return false, false, fmt.Errorf("project %q has active or queued job %s (%s); wait for completion or cancel it before renewing", project, j.ID, j.Status)
		}
	}
	return true, pv.Paused, nil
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

func writePrivateFileAtomic(dest string, data []byte) error {
	owner, err := secretstore.CurrentOwner()
	if err != nil {
		return err
	}
	dir := filepath.Dir(dest)
	dirFile, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer dirFile.Close()
	dirInfo, err := dirFile.Stat()
	if err != nil {
		return err
	}
	if err := checkPrivateOwnedFile(dirInfo, owner.UID, true, secretstore.DirPerm); err != nil {
		return err
	}
	if err := secretstore.CheckNoACLFD(dirFile.Fd()); err != nil {
		return err
	}
	if info, err := os.Lstat(dest); err == nil {
		if err := checkPrivateOwnedFile(info, owner.UID, false, secretstore.FilePerm); err != nil {
			return err
		}
		if err := secretstore.CheckNoACLPath(dest); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, renewTempPrefix+hex.EncodeToString(nonce[:])+renewTempSuffix)
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, secretstore.FilePerm)
	if err != nil {
		return err
	}
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if info, err := f.Stat(); err != nil {
		_ = f.Close()
		return err
	} else if err := checkPrivateOwnedFile(info, owner.UID, false, secretstore.FilePerm); err != nil {
		_ = f.Close()
		return err
	} else if err := secretstore.CheckNoACLFD(f.Fd()); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := secretstore.SyncFile(f); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	removeTmp = false
	if err := secretstore.SyncFile(dirFile); err != nil {
		return err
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

func formatStandingRenewText(w io.Writer, res standingRenewResult) error {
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
		if res.ProjectPaused {
			fmt.Fprintf(w, "  daemon:       re-registered (project remains paused; run 'basecamp project resume %s' when ready)\n", res.Project)
		} else {
			fmt.Fprintf(w, "  daemon:       re-registered and ready\n")
		}
	} else {
		fmt.Fprintf(w, "  daemon:       not running or project not yet registered; run 'basecamp project register %s' once the daemon is running\n", res.Project)
	}
	return nil
}
