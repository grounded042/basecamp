package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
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

func addPublishFlags(flags *flag.FlagSet, req *publish.Request) {
	flags.StringVar(&req.Repository, "repo", "", "reviewed GitHub repository as owner/name")
	flags.Int64Var(&req.RepositoryID, "repo-id", 0, "reviewed numeric GitHub repository ID")
	flags.StringVar(&req.Source, "source", "", "absolute path to a trusted local repository with the base commit")
	flags.StringVar(&req.Base, "base", "", "expected full commit ID on GitHub main")
	flags.StringVar(&req.JobID, "job-id", "", "unique job ID used under basecamp/")
	flags.Int64Var(&req.AppID, "app-id", 0, "reviewed publishing GitHub App ID")
	flags.Int64Var(&req.InstallationID, "installation-id", 0, "reviewed GitHub App installation ID")
	flags.StringVar(&req.KeyFile, "app-key", "", "absolute path to the private host-only App key file")
	flags.StringVar(&req.Keychain, "app-keychain", "", "absolute path to a dedicated macOS Keychain holding the App signing key")
	flags.StringVar(&req.Check, "ci-check", "", "expected required CI check context")
	flags.Int64Var(&req.CIAppID, "ci-app-id", 0, "reviewed independent CI GitHub App ID")
	flags.Int64Var(&req.OwnerReviewRulesetID, "owner-review-ruleset-id", 0, "reviewed main ruleset granting the repository owner a PR-only approval exception")
	flags.StringVar(&req.OwnerGH, "owner-gh", "", "absolute path to trusted gh for supervised, read-only ruleset checks")
}
