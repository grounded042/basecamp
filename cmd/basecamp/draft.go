package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/publish"
)

type draftOptions struct {
	request         publish.Request
	assignment      publish.TaskAssignment
	taskRecordPath  string
	publisher       string
	publisherDigest string
	structured      bool
	deployed        bool
}

func (d *draftOptions) validate(ctx context.Context) error {
	if !filepath.IsAbs(d.request.Source) || gitinput.ObjectFormat(d.request.Base) != "sha1" {
		return errors.New("draft-pr requires an absolute source path and the exact starting commit SHA-1")
	}
	if err := publish.ValidateTarget(d.request); err != nil {
		return err
	}
	if err := d.verifyPublisher(); err != nil {
		return err
	}
	if d.request.TargetBranch == "" {
		branch, err := d.resolveDefaultBranch(ctx)
		if err != nil {
			return err
		}
		d.request.TargetBranch = branch
	}
	assignment, err := publish.NewTaskAssignment(
		d.request.JobID, d.request.Repository, d.request.RepositoryID,
		d.request.TargetBranch, d.request.Base,
	)
	if err != nil {
		return err
	}
	d.assignment = assignment
	return nil
}

func (d draftOptions) resolveDefaultBranch(ctx context.Context) (string, error) {
	if d.structured {
		if err := execution.Mark(ctx, execution.PublishingPreflight, execution.Started); err != nil {
			return "", err
		}
	}
	failed := func(err error) (string, error) {
		if d.structured {
			return "", execution.Finish(ctx, execution.PublishingPreflight, execution.PublisherUnavailable, err)
		}
		return "", err
	}
	if err := d.verifyPublisher(); err != nil {
		return failed(err)
	}
	args := []string{
		"publish", "-resolve-default-branch",
		"-repo", d.request.Repository, "-repo-id", strconv.FormatInt(d.request.RepositoryID, 10),
		"-app-id", strconv.FormatInt(d.request.AppID, 10), "-installation-id", strconv.FormatInt(d.request.InstallationID, 10),
		"-app-key-dir", d.request.KeyDir,
	}
	var outFile string
	if d.structured {
		dir, err := os.MkdirTemp("", "basecamp-branch-")
		if err != nil {
			return failed(err)
		}
		defer os.RemoveAll(dir)
		outFile = filepath.Join(dir, "default-branch")
		args = append(args, "-out", outFile, "-execution-events")
	}
	cmd := exec.CommandContext(ctx, d.publisher, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + os.TempDir()}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 15 * time.Second
	if !d.structured {
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return "", err
		}
		branch := strings.TrimSpace(stdout.String())
		if len(stdout.Bytes()) > 512 || strings.ContainsAny(branch, "\r\n") || publish.ValidateBranchName(branch) != nil {
			return "", errors.New("pinned publisher returned an invalid default branch")
		}
		return branch, nil
	}
	stream := publisherEvents{ctx: ctx, preflight: true, resolveOnly: true}
	cmd.Stdout = &stream
	stderr := execution.DiagnosticWriter(ctx, "Publisher stderr")
	defer stderr.Close()
	cmd.Stderr = stderr
	err := cmd.Run()
	recordPublisherExit(ctx, cmd, err)
	if stream.complete && len(stream.line) == 0 && stream.failed && err != nil {
		return "", err
	}
	if err != nil || !stream.complete || stream.failed || len(stream.line) != 0 {
		return failed(errors.Join(err, ctx.Err(), errors.New("pinned publisher did not complete default branch resolution")))
	}
	f, err := openPrivate(outFile, os.O_RDONLY)
	if err != nil {
		return failed(errors.New("pinned publisher did not produce a valid default branch file"))
	}
	data, readErr := io.ReadAll(io.LimitReader(f, 513))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || len(data) > 512 {
		return failed(errors.New("pinned publisher returned an invalid default branch"))
	}
	branch := strings.TrimSpace(string(data))
	if strings.ContainsAny(branch, "\r\n") || publish.ValidateBranchName(branch) != nil {
		return failed(errors.New("pinned publisher returned an invalid default branch"))
	}
	if err := execution.Mark(ctx, execution.PublishingPreflight, execution.Passed); err != nil {
		return "", err
	}
	return branch, nil
}

func (d draftOptions) verifyPublisher() error {
	if d.deployed {
		return checkRootPath(d.publisher, true)
	}
	if !filepath.IsAbs(d.publisher) {
		return errors.New("draft-pr requires the absolute path to the reviewed publisher")
	}
	f, err := os.OpenFile(d.publisher, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open the reviewed publisher: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o100 == 0 {
		return errors.New("the reviewed publisher must be a regular executable file")
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, f); err != nil {
		return fmt.Errorf("hash the reviewed publisher: %w", err)
	}
	if hex.EncodeToString(digest.Sum(nil)) != d.publisherDigest {
		return errors.New("publisher does not match its reviewed SHA-256")
	}
	return nil
}

func (d draftOptions) reviewAndPublish(ctx context.Context, terminal io.ReadWriter, generate func(context.Context, io.Writer) error) error {
	return d.publishPatch(ctx, generate, func(req publish.Request) error {
		a := d.assignment
		if err := publish.ValidateTaskAssignment(a); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(terminal,
			"Worker destroyed. Review the unapplied patch at %q in a separate terminal.\n"+
				"Draft target %q (target branch %q), branch %q, base %s.\n"+
				"Type publish %s to approve this patch, or press Return to cancel: ",
			req.PatchFile, a.Repository, a.TargetBranch, a.PublishBranch, a.StartCommit, req.PatchSHA256); err != nil {
			return err
		}
		return readApproval(ctx, terminal, req.PatchSHA256)
	})
}

func (d draftOptions) publishPatch(ctx context.Context, generate func(context.Context, io.Writer) error, authorize func(publish.Request) error) (err error) {
	dir, err := os.MkdirTemp("", "basecamp-draft-")
	if err != nil {
		return execution.Finish(ctx, execution.Patch, execution.PatchRejected, err)
	}
	defer func() {
		err = errors.Join(err, execution.Finish(ctx, execution.DraftCleanup, execution.CleanupFailed, os.RemoveAll(dir)))
	}()
	req := d.request
	req.PatchFile = filepath.Join(dir, "result.patch")
	hash := sha256.New()
	var summary atomic.Pointer[string]
	jobCtx := execution.WithAgentSummary(ctx, func(text string) { summary.Store(&text) })
	if err := generatePatch(req.PatchFile, hash, func(out io.Writer) error { return generate(jobCtx, out) }); err != nil {
		return err
	}
	req.PatchSHA256 = hex.EncodeToString(hash.Sum(nil))
	if err := execution.Mark(ctx, execution.Patch, execution.Started); err != nil {
		return execution.Finish(ctx, execution.Patch, execution.PatchRejected, err)
	}
	if err := execution.Finish(ctx, execution.Patch, execution.PatchRejected, authorize(req)); err != nil {
		return err
	}
	if text := summary.Load(); text != nil {
		if err := publish.StageDraftMetadata(req.PatchFile, *text); err != nil {
			execution.Detail(ctx, "Publisher", "Draft metadata could not be staged.")
		}
	}
	return d.runPublisher(ctx, req, false)
}

func readApproval(ctx context.Context, terminal io.Reader, digest string) error {
	// macOS terminals do not support Go file deadlines. A canceled wait
	// returns to the CLI, which closes the terminal and exits.
	answer := make(chan bool, 1)
	go func() {
		line, err := bufio.NewReaderSize(terminal, 128).ReadSlice('\n')
		answer <- err == nil && string(line) == "publish "+digest+"\n"
	}()
	var approved bool
	select {
	case <-ctx.Done():
		return ctx.Err()
	case approved = <-answer:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !approved {
		return errors.New("draft publication was not approved")
	}
	return nil
}

func (d draftOptions) runPublisher(ctx context.Context, r publish.Request, preflight bool) error {
	stage := execution.Publisher
	mode := "-confirm-publish"
	if preflight {
		stage, mode = execution.PublishingPreflight, "-verify-app"
	}
	if err := execution.Mark(ctx, stage, execution.Started); err != nil {
		return err
	}
	failed := func(err error) error { return execution.Finish(ctx, stage, execution.PublisherUnavailable, err) }
	if err := d.verifyPublisher(); err != nil {
		return failed(err)
	}
	// Use the same pinned executable and reduced environment at both handoffs.
	args := []string{
		"publish", mode,
		"-source", r.Source,
		"-app-id", strconv.FormatInt(r.AppID, 10), "-installation-id", strconv.FormatInt(r.InstallationID, 10),
		"-app-key-dir", r.KeyDir,
	}
	if preflight {
		args = append(args,
			"-repo", r.Repository, "-repo-id", strconv.FormatInt(r.RepositoryID, 10),
			"-base", r.Base,
		)
		if r.TargetBranch != "" {
			args = append(args, "-target-branch", r.TargetBranch)
		}
		if r.RequireCurrentBase {
			args = append(args, "-require-current-base")
		}
	} else {
		if d.taskRecordPath == "" {
			return failed(errors.New("publishing requires a trusted task record established before worker execution"))
		}
		args = append(args, "-task-record", d.taskRecordPath, "-patch", r.PatchFile, "-patch-sha256", r.PatchSHA256)
	}
	if d.structured {
		args = append(args, "-execution-events")
	}
	cmd := exec.CommandContext(ctx, d.publisher, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + os.TempDir()}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 15 * time.Second // allow the publisher to revoke its token after cancellation
	if !d.structured {
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	}
	stream := publisherEvents{ctx: ctx, preflight: preflight}
	cmd.Stdout = &stream
	stderr := execution.DiagnosticWriter(ctx, "Publisher stderr")
	defer stderr.Close()
	cmd.Stderr = stderr
	err := cmd.Run()
	recordPublisherExit(ctx, cmd, err)
	if stream.complete && len(stream.line) == 0 && stream.failed && err != nil {
		// The child already reported the specific failure.
		return err
	}
	if err != nil || !stream.complete || stream.failed || len(stream.line) != 0 {
		return failed(errors.Join(err, ctx.Err(), errors.New("pinned publisher did not complete its evidence protocol")))
	}
	if preflight {
		return execution.Mark(ctx, stage, execution.Passed)
	}
	return nil
}

func recordPublisherExit(ctx context.Context, cmd *exec.Cmd, err error) {
	if err != nil {
		execution.Detail(ctx, "Publisher", err.Error())
	} else if cmd.ProcessState != nil {
		execution.Detail(ctx, "Publisher", cmd.ProcessState.String())
	}
}

// A bounded, private stdout pipe carries allowlisted events. Record branch
// and draft evidence as it arrives, including when the child later fails.
type publisherEvents struct {
	ctx                                          context.Context
	line                                         []byte
	preflight, resolveOnly                       bool
	complete, failed, detailedFailure            bool
	signing, scope, base, revoked, branch, draft bool
}

func (s *publisherEvents) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) != 0 {
		line, rest, end := bytes.Cut(p, []byte{'\n'})
		if s.complete || len(s.line)+len(line) > 512 {
			return 0, errors.New("publisher evidence exceeded its bounds")
		}
		s.line = append(s.line, line...)
		if !end {
			break
		}
		if err := s.record(); err != nil {
			return 0, err
		}
		s.line = s.line[:0]
		p = rest
	}
	return n, nil
}

func (s *publisherEvents) record() error {
	dec := json.NewDecoder(bytes.NewReader(s.line))
	dec.DisallowUnknownFields()
	var e execution.Event
	if dec.Decode(&e) != nil || dec.Decode(new(any)) != io.EOF || !e.Valid() {
		return errors.New("invalid publisher evidence")
	}
	switch e.Stage {
	case execution.AppSigning:
		s.signing = s.signing || e.Outcome == execution.Passed
	case execution.AppScope:
		s.scope = s.scope || e.Outcome == execution.Passed
	case execution.Base:
		s.base = s.base || e.Outcome == execution.Passed
	case execution.TokenCleanup:
		s.revoked = s.revoked || e.Outcome == execution.Passed
	case execution.PublisherPatch, execution.Commit, execution.Branch, execution.Draft:
		if s.preflight {
			return errors.New("unexpected publication evidence in preflight")
		}
		s.branch = s.branch || (e.Stage == execution.Branch && e.Outcome == execution.Passed)
		s.draft = s.draft || (e.Stage == execution.Draft && e.Outcome == execution.Passed)
	case execution.Publisher:
		switch e.Outcome {
		case execution.Failed:
			s.complete, s.failed = true, true
			if s.detailedFailure {
				return nil
			}
			if s.preflight {
				e.Stage = execution.PublishingPreflight
			}
		case execution.Passed:
			if s.detailedFailure || !s.signing || !s.scope || !s.revoked ||
				(!s.resolveOnly && !s.base) ||
				(!s.preflight && (!s.branch || !s.draft)) {
				return errors.New("publisher omitted required evidence")
			}
			s.complete = true
			if s.preflight {
				return nil
			}
		default:
			return errors.New("unexpected publisher completion event")
		}
	default:
		return errors.New("unexpected publisher evidence stage")
	}
	s.detailedFailure = s.detailedFailure || e.Outcome == execution.Failed
	return execution.Record(s.ctx, e)
}
