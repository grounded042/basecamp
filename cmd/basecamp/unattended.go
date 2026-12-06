package main

import (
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

	"github.com/grounded042/basecamp/internal/codex"
	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/publish"
	"github.com/grounded042/basecamp/internal/siwc"
	"github.com/grounded042/basecamp/internal/tart"
)

const standingWorkerTimeout = 2 * time.Minute

type standingExecution struct {
	id      string
	recheck func() error
}

type standingPolicy struct {
	policyDigest      string
	ExpiresAt         time.Time   `json:"expires_at"`
	MaxAttempts       int         `json:"max_attempts"`
	IncludedUsageOnly bool        `json:"included_usage_only"`
	Tart              string      `json:"tart"`
	Image             string      `json:"image"`
	ImageSHA256       string      `json:"image_sha256"`
	Codex             string      `json:"codex"`
	Source            string      `json:"source"`
	Repository        string      `json:"repository"`
	RepositoryID      int64       `json:"repository_id"`
	TargetBranch      string      `json:"target_branch,omitempty"`
	AppID             int64       `json:"app_id"`
	InstallationID    int64       `json:"installation_id"`
	AppKeyDir         string      `json:"app_key_dir"`
	Publisher         string      `json:"publisher"`
	PublisherSHA256   string      `json:"publisher_sha256"`
	AllowedPaths      []string    `json:"allowed_paths"`
	Subscription      siwc.Config `json:"subscription"`
}

func runUnattended(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("basecamp unattended", flag.ContinueOnError)
	file := flags.String("policy", "", "absolute owner-only standing policy JSON")
	var tasks []string
	flags.Func("task", "task for the approved source (repeat to run in order)", func(task string) error {
		if len(tasks) == 100 {
			return errors.New("too many tasks in one launch")
		}
		if err := diskio.ValidateTask(task); err != nil {
			return err
		}
		tasks = append(tasks, task)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || len(tasks) == 0 {
		return errors.New("specify one or more -task arguments")
	}
	p, dir, lock, err := loadStandingPolicy(*file)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := p.checkUsage(time.Now()); err != nil {
		return err
	}
	for _, task := range tasks {
		if err := p.execute(ctx, dir, task, p.Subscription.Action, nil, func() error {
			_, err := readStandingPolicy(*file, dir, p.policyDigest)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// The optional agent is a test seam. The CLI always uses the enrolled account.
func (p standingPolicy) execute(ctx context.Context, dir, task string,
	session func(context.Context, string) (string, error), agent job.Agent, recheck func() error,
) error {
	ctx = execution.WithObserver(ctx, func(event execution.Event) error {
		_, err := fmt.Fprintln(os.Stderr, event)
		if err == nil && event.Stage == execution.Draft && event.Outcome == execution.Passed {
			_, err = fmt.Printf("Draft pull request https://github.com/%s/pull/%d\n", p.Repository, event.PullRequest)
		}
		return err
	})
	return p.executeJob(ctx, dir, task, session, agent, standingExecution{recheck: recheck})
}

var errAllowanceExhausted = errors.New("standing job allowance exhausted")

func checkAllowance(dir string, limit int) error {
	count, err := countAttempts(dir)
	if err != nil {
		return err
	}
	if count >= limit {
		return errAllowanceExhausted
	}
	return nil
}

func (p standingPolicy) executeJob(ctx context.Context, dir, task string,
	session func(context.Context, string) (string, error), agent job.Agent, options standingExecution,
) error {
	ctx, cancel := context.WithDeadline(ctx, p.ExpiresAt)
	defer cancel()
	if err := execution.Mark(ctx, execution.Policy, execution.Started); err != nil {
		return err
	}
	failPolicy := func(err error) error {
		return execution.Finish(ctx, execution.Policy, execution.PolicyUnavailable, err)
	}
	if err := p.checkUsage(time.Now()); err != nil {
		return failPolicy(err)
	}
	if err := ctx.Err(); err != nil {
		return failPolicy(err)
	}
	if err := checkAllowance(dir, p.MaxAttempts); err != nil {
		reason := execution.PolicyUnavailable
		if errors.Is(err, errAllowanceExhausted) {
			reason = execution.AllowanceExhausted
		}
		return execution.Finish(ctx, execution.Policy, reason, err)
	}
	for _, name := range []string{p.Tart, p.Image, p.Codex, p.Source, p.AppKeyDir} {
		if !filepath.IsAbs(name) {
			return failPolicy(errors.New("standing policy requires absolute trusted host paths"))
		}
	}
	if p.Subscription.StoreDir != "" && (!filepath.IsAbs(p.Subscription.StoreDir) ||
		sameOrNestedPath(p.AppKeyDir, p.Subscription.StoreDir)) {
		return failPolicy(errors.New("standing policy requires an absolute subscription store separate from app_key_dir"))
	}
	if err := siwc.ValidateModelSlug(p.Subscription.Model); err != nil {
		return failPolicy(errors.New("standing policy requires a valid subscription.model (run basecamp subscription -policy <file> models to list available models)"))
	}
	if p.TargetBranch != "" {
		if err := publish.ValidateBranchName(p.TargetBranch); err != nil {
			return failPolicy(err)
		}
	}
	digest, err := hex.DecodeString(p.ImageSHA256)
	if err != nil || len(digest) != 32 {
		return failPolicy(errors.New("standing policy requires the reviewed image SHA-256"))
	}
	if err := publish.ValidateStandingPaths(p.AllowedPaths); err != nil {
		return failPolicy(err)
	}
	task += fmt.Sprintf("\n\nStanding job scope: change only the following regular, non-executable text files: %q.", p.AllowedPaths)
	if err := diskio.ValidateTask(task); err != nil {
		return failPolicy(err)
	}
	if options.id == "" {
		var nonce [12]byte
		rand.Read(nonce[:])
		options.id = hex.EncodeToString(nonce[:])
	}
	d := draftOptions{
		publisher: p.Publisher, publisherDigest: p.PublisherSHA256, structured: true,
		request: publish.Request{
			Repository: p.Repository, RepositoryID: p.RepositoryID,
			TargetBranch: p.TargetBranch, Source: p.Source,
			JobID: options.id, AppID: p.AppID,
			InstallationID: p.InstallationID, KeyDir: p.AppKeyDir,
		},
	}
	if err := publish.ValidateTarget(d.request); err != nil {
		return failPolicy(err)
	}
	if _, err := publish.PublishBranchForTask(options.id); err != nil {
		return failPolicy(err)
	}

	var assignment publish.TaskAssignment
	var source job.Source
	pinTarget := func(targetBranch string) error {
		base, err := gitinput.Command(ctx, "/usr/bin/git", p.Source, "rev-parse", "--verify", "refs/heads/"+targetBranch+"^{commit}").Output()
		if err != nil {
			return fmt.Errorf("approved source has no committed %s ref", targetBranch)
		}
		startCommit := strings.TrimSpace(string(base))
		a, err := publish.NewTaskAssignment(options.id, p.Repository, p.RepositoryID, targetBranch, startCommit)
		if err != nil {
			return err
		}
		src, err := gitinput.ReadCommit(ctx, "/usr/bin/git", p.Source, a.StartCommit)
		if err != nil {
			return err
		}
		assignment = a
		source = src
		d.assignment = a
		d.request.TargetBranch = a.TargetBranch
		d.request.Base = a.StartCommit
		return nil
	}
	if p.TargetBranch != "" {
		if err := pinTarget(p.TargetBranch); err != nil {
			return failPolicy(err)
		}
	}
	if err := execution.Mark(ctx, execution.Policy, execution.Passed); err != nil {
		return err
	}

	preflight, stopPreflight := context.WithTimeout(ctx, 90*time.Second)
	defer stopPreflight()
	if p.TargetBranch == "" {
		resolvedBranch, err := d.resolveDefaultBranch(preflight)
		if err != nil {
			return err
		}
		if err := execution.Mark(ctx, execution.Base, execution.Started); err != nil {
			return err
		}
		if err := pinTarget(resolvedBranch); err != nil {
			return execution.Finish(ctx, execution.Base, execution.BaseFailed, err)
		}
		if err := execution.Mark(ctx, execution.Base, execution.Passed); err != nil {
			return err
		}
	}
	err = d.runPublisher(preflight, d.request, true)
	stopPreflight()
	if err != nil {
		return err
	}
	if agent == nil {
		if err := execution.Mark(ctx, execution.Subscription, execution.Started); err != nil {
			return err
		}
		access, err := session(ctx, "access")
		reason := execution.SessionUnavailable
		var httpStatus int
		switch {
		case errors.Is(err, siwc.ErrSessionMissing):
			reason = execution.SessionMissing
		case errors.Is(err, siwc.ErrRotationStorage):
			reason = execution.SessionStorage
		case errors.Is(err, siwc.ErrSessionInvalid):
			reason = execution.SessionInvalid
		case errors.Is(err, siwc.ErrRenewalNotReady):
			reason = execution.RenewalNotReady
		case errors.Is(err, siwc.ErrRenewalFailed):
			reason = execution.RenewalFailed
		case errors.Is(err, siwc.ErrModelNotAvailable):
			reason = execution.EligibilityFailed
		case errors.Is(err, siwc.ErrModelCatalogHTTP):
			reason = execution.ModelCatalogHTTPFailed
			var mce *siwc.ModelCatalogError
			if errors.As(err, &mce) && mce.Status >= 100 && mce.Status <= 599 {
				httpStatus = mce.Status
			}
		case errors.Is(err, siwc.ErrModelCatalogMalformed):
			reason = execution.ModelCatalogMalformed
		case errors.Is(err, siwc.ErrModelCatalogNetwork):
			reason = execution.ModelCatalogNetworkFailed
		case errors.Is(err, siwc.ErrEligibility):
			reason = execution.EligibilityFailed
		case err == nil:
			reason = execution.SessionInvalid
			agent, err = codex.NewSubscription(p.Codex, p.Subscription.Model, strings.NewReader(access), nil)
		}
		var result error
		if err != nil {
			ev := execution.Failure(execution.Subscription, reason, err)
			if ev.Reason == execution.ModelCatalogHTTPFailed && httpStatus != 0 {
				ev.HTTPStatus = httpStatus
			}
			result = errors.Join(err, execution.Record(ctx, ev))
		} else {
			result = execution.Mark(ctx, execution.Subscription, execution.Passed)
		}
		if reason == execution.SessionStorage && (errors.Is(err, siwc.ErrRevokedAfterStorageFailure) || errors.Is(err, siwc.ErrRevocationFailed)) {
			outcome := execution.Failed
			var revokeReason execution.Reason = execution.CleanupFailed
			if errors.Is(err, siwc.ErrRevokedAfterStorageFailure) {
				outcome, revokeReason = execution.Passed, ""
			}
			result = errors.Join(result, execution.Record(ctx, execution.Event{
				Stage: execution.SIWCRevocation, Outcome: outcome, Reason: revokeReason,
			}))
		}
		if result != nil {
			return result
		}
	}
	if err := execution.Mark(ctx, execution.Admission, execution.Started); err != nil {
		return err
	}
	if options.recheck != nil {
		if err := options.recheck(); err != nil {
			return execution.Finish(ctx, execution.Admission, execution.PolicyUnavailable, err)
		}
	}
	if err := p.checkUsage(time.Now()); err != nil {
		return execution.Finish(ctx, execution.Admission, execution.PolicyUnavailable, err)
	}
	if err := ctx.Err(); err != nil {
		return execution.Finish(ctx, execution.Admission, execution.PolicyUnavailable, err)
	}
	err = execution.Admit(ctx, func() error {
		if err := p.checkUsage(time.Now()); err != nil {
			return err
		}
		return reserveAttempt(dir, d.request.JobID, p.MaxAttempts)
	})
	reason := execution.LedgerUnavailable
	switch {
	case errors.Is(err, errAllowanceExhausted):
		reason = execution.AllowanceExhausted
	case errors.Is(err, execution.ErrAdmissionBlocked):
		reason = execution.AdmissionBlocked
	}
	if err := execution.Finish(ctx, execution.Admission, reason, err); err != nil {
		return err
	}

	// Establish the immutable trusted task record before worker execution.
	taskRecordPath := filepath.Join(dir, "task-"+assignment.TaskID+".json")
	if _, err := publish.CreateTaskRecord(taskRecordPath, assignment); err != nil {
		return execution.Finish(ctx, execution.Provision, execution.ProvisionFailed, err)
	}
	d.taskRecordPath = taskRecordPath

	if err := ctx.Err(); err != nil {
		return execution.Finish(ctx, execution.Provision, execution.ProvisionFailed, err)
	}
	jobCtx, stopJob := context.WithTimeout(ctx, standingWorkerTimeout)
	patch, err := job.Run(jobCtx, tart.Provisioner{Tart: p.Tart, Image: p.Image, SHA256: p.ImageSHA256}, agent,
		job.Request{Source: source, Task: task})
	err = errors.Join(err, jobCtx.Err())
	stopJob()
	if err != nil {
		return err
	}
	return d.publishPatch(ctx, patch, func(r publish.Request) error {
		return publish.ValidateStandingPatch(ctx, r, patch, p.AllowedPaths)
	})
}

func runSubscription(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("basecamp subscription", flag.ContinueOnError)
	file := flags.String("policy", "", "absolute owner-only standing policy JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	action := flags.Arg(0)
	if flags.NArg() != 1 || (action != "enroll" && action != "models" && action != "revoke") {
		return errors.New("usage: basecamp subscription -policy /absolute/policy.json enroll|models|revoke")
	}
	p, _, lock, err := loadStandingPolicy(*file)
	if err != nil {
		return err
	}
	defer lock.Close()
	if action == "models" {
		models, err := p.Subscription.ListModels(ctx)
		if err != nil {
			return err
		}
		return writeSubscriptionModels(os.Stdout, p.Subscription.Model, models)
	}
	if action == "enroll" {
		if err := p.checkUsage(time.Now()); err != nil {
			return err
		}
		terminal, closeTerminal, err := openOwnerTerminal()
		if err != nil {
			return err
		}
		defer closeTerminal()
		fmt.Fprintln(terminal, "In https://chatgpt.com/settings/usage, verify Basecamp may use your included plan and that app credit use, automatic reload and any workspace paid overage are off.")
		p.Subscription.Authorize = func(_ context.Context, authorizeURL string) error {
			_, err := fmt.Fprintf(terminal, "\nOpen this authorization URL in your personal browser on this Mac to complete sign-in:\n%s\n\nWaiting for the local loopback callback...\n", authorizeURL)
			return err
		}
	}
	if _, err := p.Subscription.Action(ctx, action); err != nil {
		return err
	}
	if action == "enroll" {
		fmt.Println("Standing ChatGPT session enrolled in the private Basecamp credential store.")
	} else {
		fmt.Println("Standing ChatGPT session revocation confirmed and the local credential record removed.")
	}
	return nil
}

type subscriptionModelsOutput struct {
	ConfiguredModel          string       `json:"configured_model,omitempty"`
	ConfiguredModelAvailable *bool        `json:"configured_model_available,omitempty"`
	Models                   []siwc.Model `json:"models"`
}

func writeSubscriptionModels(w io.Writer, configuredModel string, models []siwc.Model) error {
	if models == nil {
		models = []siwc.Model{}
	}
	out := subscriptionModelsOutput{Models: models}
	if configuredModel != "" {
		available := slices.ContainsFunc(models, func(m siwc.Model) bool { return m.Slug == configuredModel })
		out.ConfiguredModel = configuredModel
		out.ConfiguredModelAvailable = &available
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func sameOrNestedPath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if ca == cb || ca == "/" || cb == "/" {
		return true
	}
	return strings.HasPrefix(ca, cb+"/") || strings.HasPrefix(cb, ca+"/")
}

func (p standingPolicy) checkUsage(now time.Time) error {
	if !p.IncludedUsageOnly || !now.Before(p.ExpiresAt) || p.MaxAttempts < 1 || p.MaxAttempts > 100 {
		return errors.New("standing policy requires an unexpired included-usage authorization for 1–100 attempts")
	}
	return nil
}

func loadStandingPolicy(name string) (standingPolicy, string, *os.File, error) {
	return loadPinnedStandingPolicy(name, "")
}

func standingDir(name string) (string, error) {
	if os.Geteuid() == 0 {
		return "", errors.New("standing authorization requires an unprivileged host user")
	}
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return "", errors.New("expected an absolute standing policy path")
	}
	dir := filepath.Dir(name)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || !privateOwner(info) || info.Mode().Perm() != 0o700 {
		return "", errors.New("standing policy directory must be owner-only mode 0700")
	}
	return dir, nil
}

func loadPinnedStandingPolicy(name, pin string) (standingPolicy, string, *os.File, error) {
	var p standingPolicy
	dir, err := standingDir(name)
	if err != nil {
		return p, "", nil, err
	}
	lock, err := lockUnattended(dir)
	if err != nil {
		return p, "", nil, err
	}
	p, err = readStandingPolicy(name, dir, pin)
	if err != nil {
		lock.Close()
		return p, "", nil, err
	}
	return p, dir, lock, nil
}

func readStandingPolicy(name, dir, pin string) (standingPolicy, error) {
	var p standingPolicy
	f, err := openPrivate(name, os.O_RDONLY)
	if err != nil {
		return p, errors.New("standing policy must be an owner-only regular file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 16<<10+1))
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || len(data) > 16<<10 || dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF {
		return p, errors.New("invalid standing policy JSON")
	}
	p.policyDigest = fmt.Sprintf("%x", sha256.Sum256(data))
	if pin != "" && p.policyDigest != pin {
		return p, errors.New("standing policy no longer matches the registered SHA-256")
	}
	if p.Subscription.StoreDir == "" {
		p.Subscription.StoreDir = filepath.Join(dir, "siwc")
	}
	return p, nil
}

func openOwnerTerminal() (*os.File, func(), error) {
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		return tty, func() { _ = tty.Close() }, nil
	}
	if isTerminal(os.Stdin) && isTerminal(os.Stderr) {
		return os.Stderr, func() {}, nil
	}
	return nil, nil, errors.New("owner enrollment requires an interactive Mac terminal")
}

func privateOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0o077 == 0
}

func openPrivate(name string, flags int) (*os.File, error) {
	f, err := os.OpenFile(name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !privateOwner(info) {
		f.Close()
		return nil, errors.New("unsafe standing authorization file")
	}
	return f, nil
}

func lockUnattended(dir string) (*os.File, error) {
	f, err := openPrivate(filepath.Join(dir, "run.lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("the standing policy is already in use or cannot be locked")
	}
	return f, nil
}

func countAttempts(dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "attempt-") {
			count++
		}
	}
	return count, nil
}

func reserveAttempt(dir, jobID string, max int) error {
	if err := checkAllowance(dir, max); err != nil {
		return err
	}
	f, err := openPrivate(filepath.Join(dir, "attempt-"+jobID), os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintln(f, time.Now().UTC().Format(time.RFC3339))
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
