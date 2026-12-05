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
}

func (d *draftOptions) validate() error {
	if !filepath.IsAbs(d.request.Source) || gitinput.ObjectFormat(d.request.Base) != "sha1" {
		return errors.New("draft-pr requires an absolute source path and the exact starting commit SHA-1")
	}
	if d.request.TargetBranch == "" {
		d.request.TargetBranch = "main"
	}
	if err := publish.ValidateTarget(d.request); err != nil {
		return err
	}
	assignment, err := publish.NewTaskAssignment(
		d.request.JobID, d.request.Repository, d.request.RepositoryID,
		d.request.TargetBranch, d.request.Base,
	)
	if err != nil {
		return err
	}
	d.assignment = assignment
	return d.verifyPublisher()
}

func (d draftOptions) verifyPublisher() error {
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

func (d draftOptions) reviewAndPublish(ctx context.Context, terminal io.ReadWriter, patch []byte) error {
	return d.publishPatch(ctx, patch, func(req publish.Request) error {
		review, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		a := d.assignment
		if a.TaskID == "" {
			targetBranch := req.TargetBranch
			if targetBranch == "" {
				targetBranch = "main"
			}
			a = publish.TaskAssignment{
				TaskID:        req.JobID,
				Repository:    req.Repository,
				RepositoryID:  req.RepositoryID,
				TargetBranch:  targetBranch,
				StartCommit:   req.Base,
				PublishBranch: "basecamp/" + req.JobID,
			}
		}
		if _, err := fmt.Fprintf(terminal,
			"Worker destroyed. Review the unapplied patch at %q in a separate terminal.\n"+
				"Draft target %q (target branch %q), branch %q, base %s.\n"+
				"Type publish %s to approve this patch within 5 minutes, or press Return to cancel: ",
			req.PatchFile, a.Repository, a.TargetBranch, a.PublishBranch, a.StartCommit, req.PatchSHA256); err != nil {
			return err
		}
		return readApproval(review, terminal, req.PatchSHA256)
	})
}

func (d draftOptions) publishPatch(ctx context.Context, patch []byte, authorize func(publish.Request) error) (err error) {
	if err := execution.Mark(ctx, execution.Patch, execution.Started); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return execution.Finish(ctx, execution.Patch, execution.PatchRejected, err)
	}
	if len(patch) == 0 {
		return execution.Finish(ctx, execution.Patch, execution.PatchRejected, errors.New("worker returned an empty patch"))
	}
	dir, err := os.MkdirTemp("", "basecamp-draft-")
	if err != nil {
		return execution.Finish(ctx, execution.Patch, execution.PatchRejected, err)
	}
	defer func() {
		err = errors.Join(err, execution.Finish(ctx, execution.DraftCleanup, execution.CleanupFailed, os.RemoveAll(dir)))
	}()
	req := d.request
	req.PatchFile = filepath.Join(dir, "result.patch")
	req.PatchSHA256 = fmt.Sprintf("%x", sha256.Sum256(patch))
	if err := writePatch(req.PatchFile, patch); err != nil {
		return execution.Finish(ctx, execution.Patch, execution.PatchRejected, err)
	}
	if err := execution.Finish(ctx, execution.Patch, execution.PatchRejected, authorize(req)); err != nil {
		return err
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
		targetBranch := r.TargetBranch
		if targetBranch == "" {
			targetBranch = "main"
		}
		args = append(args,
			"-repo", r.Repository, "-repo-id", strconv.FormatInt(r.RepositoryID, 10),
			"-target-branch", targetBranch, "-base", r.Base,
		)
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
	err := cmd.Run()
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

// A bounded, private stdout pipe carries allowlisted events. Record branch
// and draft evidence as it arrives, including when the child later fails.
type publisherEvents struct {
	ctx                                          context.Context
	line                                         []byte
	preflight, complete, failed, detailedFailure bool
	signing, scope, base, revoked, branch, draft bool
	count                                        int
}

func (s *publisherEvents) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) != 0 {
		line, rest, end := bytes.Cut(p, []byte{'\n'})
		if s.complete || len(s.line)+len(line) > 512 || s.count >= 36 {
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
	s.count++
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
			if s.detailedFailure || !s.signing || !s.scope || !s.base || !s.revoked ||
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
