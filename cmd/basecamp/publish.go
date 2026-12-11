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
	flags.StringVar(&req.TaskRecordPath, "task-record", "", "absolute path to the trusted Basecamp task record JSON")
	flags.StringVar(&req.PatchFile, "patch", "", "absolute path to the reviewed patch artifact")
	flags.StringVar(&req.PatchSHA256, "patch-sha256", "", "approved SHA-256 of the patch artifact")
	flags.BoolVar(&req.VerifyOnly, "verify-app", false, "verify App installation, repository identity, and token revocation before publishing")
	flags.BoolVar(&req.RequireCurrentBase, "require-current-base", false, "require the pinned base to match the current GitHub target branch")
	resolveDefault := flags.Bool("resolve-default-branch", false, "resolve the repository's current default branch via GitHub metadata without writing")
	outPath := flags.String("out", "", "optional absolute file path in an owner-only directory to write the resolved default branch")
	flags.BoolVar(&req.ReconcileOnly, "reconcile", false, "reconcile remote GitHub state against a trusted task record's pending publishing intent")
	events := flags.Bool("execution-events", false, "emit structured execution evidence for the standing parent")
	agentSummary := flags.Bool("agent-summary-stdin", false, "read optional agent report from the standing parent's private stdin pipe")
	confirmed := flags.Bool("confirm-publish", false, "confirm owner approval for this reviewed patch using the trusted task record")
	if err := flags.Parse(args); err != nil {
		return err
	}
	modes := 0
	for _, set := range []bool{*confirmed, req.VerifyOnly, req.ReconcileOnly, *resolveDefault} {
		if set {
			modes++
		}
	}
	if flags.NArg() != 0 || modes != 1 {
		return errors.New("select exactly one of -verify-app, -resolve-default-branch, -confirm-publish, or -reconcile (see basecamp publish -help)")
	}
	if *outPath != "" && !*resolveDefault {
		return errors.New("-out is only supported with -resolve-default-branch")
	}
	if req.RequireCurrentBase && (!req.VerifyOnly || req.Base == "") {
		return errors.New("-require-current-base requires -verify-app with a pinned base")
	}
	if *resolveDefault && *events && *outPath == "" {
		return errors.New("-resolve-default-branch with -execution-events requires -out")
	}
	if *agentSummary {
		if !*confirmed || !localTokenInput(os.Stdin) {
			return errors.New("-agent-summary-stdin requires confirmed publishing and a private stdin pipe")
		}
		data, err := io.ReadAll(io.LimitReader(os.Stdin, execution.StateReserve+1))
		if err == nil && len(data) <= execution.StateReserve {
			req.AgentSummary = string(data)
		}
	}
	if *events {
		ctx = execution.WithDiagnostics(ctx, nil, func(message string) { fmt.Fprintln(os.Stderr, message) })
	}
	if *resolveDefault {
		if *events {
			encoder := json.NewEncoder(os.Stdout)
			ctx = execution.WithObserver(ctx, func(e execution.Event) error { return encoder.Encode(e) })
			branch, err := publish.ResolveDefaultBranch(ctx, req)
			if err == nil {
				err = writePrivateOutput(*outPath, []byte(branch+"\n"))
			}
			return execution.Finish(ctx, execution.Publisher, execution.PublisherUnavailable, err)
		}
		branch, err := publish.ResolveDefaultBranch(ctx, req)
		if err != nil {
			return err
		}
		if *outPath != "" {
			return writePrivateOutput(*outPath, []byte(branch+"\n"))
		}
		fmt.Println(branch)
		return nil
	}
	if *events {
		encoder := json.NewEncoder(os.Stdout)
		ctx = execution.WithObserver(ctx, func(e execution.Event) error { return encoder.Encode(e) })
		_, err := publish.Publish(ctx, req)
		return execution.Finish(ctx, execution.Publisher, execution.PublisherUnavailable, err)
	}
	result, err := publish.Publish(ctx, req)
	if req.VerifyOnly && err == nil {
		fmt.Println("GitHub App scope, repository identity, and token revocation verified.")
	} else if req.ReconcileOnly && err == nil {
		if result.PullRequest != 0 {
			rec, loadErr := publish.LoadTaskRecord(req.TaskRecordPath)
			if loadErr == nil {
				fmt.Printf("Reconciled draft pull request https://github.com/%s/pull/%d (branch %s at %s)\n",
					rec.Assignment.Repository, result.PullRequest, result.Branch, result.Commit)
			} else {
				fmt.Printf("Reconciled draft pull request #%d (branch %s at %s)\n", result.PullRequest, result.Branch, result.Commit)
			}
		} else if result.Branch != "" {
			fmt.Printf("Reconciled task branch %s at %s.\n", result.Branch, result.Commit)
		} else {
			fmt.Println("Reconciled task record: no remote task branch has been published.")
		}
	} else if result.PullRequest != 0 {
		repo := req.Repository
		if repo == "" && req.TaskRecordPath != "" {
			if rec, loadErr := publish.LoadTaskRecord(req.TaskRecordPath); loadErr == nil {
				repo = rec.Assignment.Repository
			}
		}
		fmt.Printf("Draft pull request https://github.com/%s/pull/%d\n", repo, result.PullRequest)
	} else if result.Branch != "" {
		fmt.Fprintf(os.Stderr, "Task branch %s was updated to %s. Reconcile before retrying.\n", result.Branch, result.Commit)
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

func writePrivateOutput(path string, data []byte) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("output path must be a clean absolute path")
	}
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dirInfo.IsDir() || !privateOwner(dirInfo) {
		return errors.New("output directory must be an owner-only directory")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func addPublishFlags(flags *flag.FlagSet, req *publish.Request) {
	flags.StringVar(&req.Repository, "repo", "", "reviewed GitHub repository as owner/name (for -verify-app, -resolve-default-branch, and draft-pr)")
	flags.Int64Var(&req.RepositoryID, "repo-id", 0, "reviewed numeric GitHub repository ID (for -verify-app, -resolve-default-branch, and draft-pr)")
	flags.StringVar(&req.TargetBranch, "target-branch", "", "assigned pull request target branch (resolves the repository's default branch when omitted for -verify-app and draft-pr)")
	flags.StringVar(&req.Source, "source", "", "absolute path to a trusted local repository with the starting commit")
	flags.StringVar(&req.Base, "base", "", "exact starting commit SHA-1 (for -verify-app and draft-pr)")
	flags.StringVar(&req.JobID, "job-id", "", "immutable task ID used under basecamp/ (for draft-pr)")
	flags.Int64Var(&req.AppID, "app-id", 0, "reviewed publishing GitHub App ID")
	flags.Int64Var(&req.InstallationID, "installation-id", 0, "reviewed GitHub App installation ID")
	flags.StringVar(&req.KeyDir, "app-key-dir", "", "absolute path to the private Basecamp GitHub App key store directory")
}
