package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/publish"
)

type draftOptions struct {
	request         publish.Request
	publisher       string
	publisherDigest string
	home            string
	stdout, stderr  io.Writer
}

func (d draftOptions) validate() error {
	if !filepath.IsAbs(d.request.Source) || gitinput.ObjectFormat(d.request.Base) != "sha1" {
		return errors.New("draft-pr requires an absolute source path and the full expected GitHub main commit")
	}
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
		if _, err := fmt.Fprintf(terminal,
			"Worker destroyed. Review the unapplied patch at %q in a separate terminal.\n"+
				"Draft target %q, branch %q, base %s.\n"+
				"Type publish %s to approve this patch within 5 minutes, or press Return to cancel: ",
			req.PatchFile, req.Repository, "basecamp/"+req.JobID, req.Base, req.PatchSHA256); err != nil {
			return err
		}
		return readApproval(review, terminal, req.PatchSHA256)
	})
}

func (d draftOptions) publishPatch(ctx context.Context, patch []byte, authorize func(publish.Request) error) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(patch) == 0 {
		return errors.New("worker returned an empty patch")
	}
	dir, err := os.MkdirTemp("", "basecamp-draft-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	req := d.request
	req.PatchFile = filepath.Join(dir, "result.patch")
	req.PatchSHA256 = fmt.Sprintf("%x", sha256.Sum256(patch))
	if err := writePatch(req.PatchFile, patch); err != nil {
		return err
	}

	if err := authorize(req); err != nil {
		return err
	}
	return d.publish(ctx, req)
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

func (d draftOptions) publish(ctx context.Context, r publish.Request) error {
	if err := d.verifyPublisher(); err != nil {
		return err
	}
	home := d.home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if !filepath.IsAbs(home) {
		return errors.New("publishing requires an absolute host home directory")
	}
	// Use the enrolled publisher's CLI so only that executable uses the App key.
	// It independently validates the patch and rechecks GitHub before writing.
	args := []string{"publish", "-confirm-publish",
		"-repo", r.Repository, "-repo-id", strconv.FormatInt(r.RepositoryID, 10),
		"-source", r.Source, "-base", r.Base, "-job-id", r.JobID,
		"-patch", r.PatchFile, "-patch-sha256", r.PatchSHA256,
		"-app-id", strconv.FormatInt(r.AppID, 10), "-installation-id", strconv.FormatInt(r.InstallationID, 10),
		"-app-key", r.KeyFile, "-app-keychain", r.Keychain,
		"-ci-check", r.Check, "-ci-app-id", strconv.FormatInt(r.CIAppID, 10), "-owner-gh", r.OwnerGH}
	if r.OwnerReviewRulesetID != 0 {
		args = append(args, "-owner-review-ruleset-id", strconv.FormatInt(r.OwnerReviewRulesetID, 10))
	}
	cmd := exec.CommandContext(ctx, d.publisher, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "TMPDIR=" + filepath.Dir(filepath.Dir(r.PatchFile))}
	cmd.Stdout, cmd.Stderr = d.stdout, d.stderr
	if d.stdout == nil {
		cmd.Stdout = os.Stdout
	}
	if d.stderr == nil {
		cmd.Stderr = os.Stderr
	}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 15 * time.Second // allow the publisher to revoke its token after cancellation
	return cmd.Run()
}
