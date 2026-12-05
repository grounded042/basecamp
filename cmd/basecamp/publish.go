package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/publish"
)

func runPublish(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("basecamp publish", flag.ContinueOnError)
	var req publish.Request
	addPublishFlags(flags, &req)
	flags.StringVar(&req.PatchFile, "patch", "", "absolute path to the reviewed patch artifact")
	flags.StringVar(&req.PatchSHA256, "patch-sha256", "", "approved SHA-256 of the patch artifact")
	flags.BoolVar(&req.VerifyOnly, "verify-app", false, "verify App installation, current protections, and revocation before publishing")
	events := flags.Bool("execution-events", false, "emit structured execution evidence for the standing parent")
	confirmed := flags.Bool("confirm-publish", false, "confirm owner approval for this reviewed patch and GitHub repository")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *confirmed == req.VerifyOnly {
		return errors.New("select -verify-app for verification or -confirm-publish for an explicitly approved job (see basecamp publish -help)")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if *events {
		encoder := json.NewEncoder(os.Stdout)
		ctx = execution.WithObserver(ctx, func(e execution.Event) error { return encoder.Encode(e) })
		_, err := publish.Publish(ctx, req)
		return execution.Finish(ctx, execution.Publisher, execution.PublisherUnavailable, err)
	}
	result, err := publish.Publish(ctx, req)
	if req.VerifyOnly && err == nil {
		fmt.Println("GitHub App scope, main protections, and token revocation verified.")
	} else if result.PullRequest != 0 {
		fmt.Printf("Draft pull request https://github.com/%s/pull/%d\n", req.Repository, result.PullRequest)
	} else if result.Branch != "" {
		fmt.Fprintf(os.Stderr, "Job branch %s was created. Review it before retrying.\n", result.Branch)
	}
	return err
}

func runAppKey(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("basecamp app-key", flag.ContinueOnError)
	dir := flags.String("dir", "", "absolute path to the private Basecamp GitHub App key store directory")
	policyFile := flags.String("policy", "", "absolute owner-only standing policy JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	action := flags.Arg(0)
	if flags.NArg() != 1 || (action != "enroll" && action != "replace" && action != "remove") {
		return errors.New("usage: basecamp app-key (-dir /absolute/secrets/github-app | -policy /absolute/policy.json) enroll|replace|remove")
	}
	if (*dir != "") == (*policyFile != "") {
		return errors.New("select exactly one target with -dir or -policy")
	}
	targetDir := *dir
	if *policyFile != "" {
		p, _, lock, err := loadStandingPolicy(*policyFile)
		if err != nil {
			return err
		}
		defer lock.Close()
		if !filepath.IsAbs(p.AppKeyDir) || (p.Subscription.StoreDir != "" && sameOrNestedPath(p.AppKeyDir, p.Subscription.StoreDir)) {
			return errors.New("standing policy requires an absolute app_key_dir separate from subscription.store_dir")
		}
		targetDir = p.AppKeyDir
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	switch action {
	case "enroll", "replace":
		if !privateKeyInput(os.Stdin) {
			return errors.New("GitHub App private key must be supplied on a private stdin pipe or Unix socket")
		}
		pemData, err := io.ReadAll(io.LimitReader(os.Stdin, publish.MaxKeyFileSize+1))
		defer clear(pemData)
		if err != nil {
			return errors.New("could not read GitHub App private key from private stdin")
		}
		if len(pemData) == 0 || len(pemData) > publish.MaxKeyFileSize {
			return publish.ErrInvalidKey
		}
		if action == "enroll" {
			info, err := publish.EnrollKey(ctx, targetDir, pemData)
			if err != nil {
				return err
			}
			fmt.Printf("Enrolled %d-bit RSA GitHub App signing key (public key SHA-256: %s).\n", info.Bits, info.FingerprintSHA256)
			fmt.Println("Remove any temporary key download files. Note: file-backed keys are exportable by this service account.")
			return nil
		}
		info, err := publish.ReplaceKey(ctx, targetDir, pemData)
		if err != nil {
			return err
		}
		fmt.Printf("Replaced GitHub App signing key with %d-bit RSA key (public key SHA-256: %s).\n", info.Bits, info.FingerprintSHA256)
		fmt.Println("Local key replacement succeeded. Revoke any retired private key separately in GitHub App settings.")
		return nil
	case "remove":
		res, err := publish.RemoveKey(ctx, targetDir)
		if err != nil {
			return err
		}
		if res.FingerprintSHA256 != "" {
			fmt.Printf("Removed local GitHub App signing key (public key SHA-256: %s).\n", res.FingerprintSHA256)
		} else {
			fmt.Println("Removed local GitHub App signing key file.")
		}
		fmt.Println("Remote GitHub key revocation was NOT performed; delete or revoke the private key separately in GitHub App settings.")
		return nil
	}
	return nil
}

func privateKeyInput(input *os.File) bool {
	info, err := input.Stat()
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeNamedPipe != 0 {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return false
		}
		if stat.Nlink == 0 {
			// Anonymous pipe on Darwin/BSD (no filesystem link; XNU sets mode 0440).
			return true
		}
		// Reject group/world-accessible FIFOs; on Darwin any filesystem-linked
		// FIFO (Nlink > 0) must also be owned by this user.
		if info.Mode().Perm()&0o077 != 0 {
			return false
		}
		return runtime.GOOS != "darwin" || stat.Uid == uint32(os.Geteuid())
	}
	if info.Mode()&os.ModeSocket == 0 {
		return false
	}
	address, err := syscall.Getsockname(int(input.Fd()))
	_, unix := address.(*syscall.SockaddrUnix)
	return err == nil && unix
}

func addPublishFlags(flags *flag.FlagSet, req *publish.Request) {
	flags.StringVar(&req.Repository, "repo", "", "reviewed GitHub repository as owner/name")
	flags.Int64Var(&req.RepositoryID, "repo-id", 0, "reviewed numeric GitHub repository ID")
	flags.StringVar(&req.Source, "source", "", "absolute path to a trusted local repository with the base commit")
	flags.StringVar(&req.Base, "base", "", "expected full commit ID on GitHub main")
	flags.StringVar(&req.JobID, "job-id", "", "unique job ID used under basecamp/")
	flags.Int64Var(&req.AppID, "app-id", 0, "reviewed publishing GitHub App ID")
	flags.Int64Var(&req.InstallationID, "installation-id", 0, "reviewed GitHub App installation ID")
	flags.StringVar(&req.KeyDir, "app-key-dir", "", "absolute path to the private Basecamp GitHub App key store directory")
	flags.StringVar(&req.Check, "ci-check", "", "expected required CI check context")
	flags.Int64Var(&req.CIAppID, "ci-app-id", 0, "reviewed independent CI GitHub App ID")
	flags.Int64Var(&req.OwnerReviewRulesetID, "owner-review-ruleset-id", 0, "reviewed main ruleset granting the repository owner a PR-only approval exception")
	flags.StringVar(&req.OwnerGH, "owner-gh", "", "absolute path to trusted gh for supervised, read-only ruleset checks")
}
