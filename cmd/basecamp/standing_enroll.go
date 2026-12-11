package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/publish"
	"github.com/grounded042/basecamp/internal/siwc"
)

func runStandingEnroll(ctx context.Context, preState string, args []string) error {
	flags := flag.NewFlagSet("basecamp standing enroll", flag.ContinueOnError)
	state := flags.String("state", preState, "absolute private daemon state directory")
	repository := flags.String("repo", "", "GitHub repository in owner/repository form")
	appID := flags.Int64("app-id", 0, "ID of the enrolled GitHub App")
	installationID := flags.Int64("installation-id", 0, "ID of the authorized GitHub App installation")
	registration := flags.String("registration", "", "existing SIWC registration file (defaults to standing/siwc-registration.json beside the daemon state directory)")
	attempts := flags.Int("attempts", 0, "total authorized attempts (1–100)")
	expires := flags.String("expires", "", "authorization expiry in RFC3339")
	model := flags.String("model", "", "approved SIWC model slug")
	repositoryScope := flags.Bool("repository", false, "authorize repository-wide draft PR proposals")
	paths := flags.String("paths", "", "authorize draft PR proposals for these comma-separated text paths")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New("usage: basecamp standing enroll [flags] <project>")
	}
	expiry, err := time.Parse(time.RFC3339, *expires)
	if err != nil {
		return errors.New("enrollment requires -expires in RFC3339")
	}
	p := standingPolicy{
		Repository: *repository, AppID: *appID, InstallationID: *installationID,
		ExpiresAt: expiry.UTC(), MaxAttempts: *attempts, IncludedUsageOnly: true,
		Subscription: siwc.Config{Model: *model, Registration: *registration},
	}
	if *repositoryScope {
		p.Scope = publish.StandingScopeRepository
	}
	if *paths != "" {
		p.AllowedPaths = strings.Split(*paths, ",")
	}
	dir, source := resolveControlStateDir(*state)
	project := flags.Arg(0)
	if err := enrollStandingProject(ctx, dir, project, p, publish.ResolveRepository, promptOwnerStandingConfirmation); err != nil {
		return err
	}
	op := detectOperatorCommands(*state, dir, source)
	fmt.Printf("Registered %q paused. Run '%s' when ready.\n", project, op.routine("project", "resume", project))
	return nil
}

func enrollStandingProject(ctx context.Context, stateDir, project string, p standingPolicy,
	resolve func(context.Context, publish.Request) (publish.RepositoryIdentity, error),
	confirm func(summary, expected string) (bool, error),
) error {
	if !control.ValidID(project) || !filepath.IsAbs(stateDir) || filepath.Clean(stateDir) != stateDir || os.Geteuid() == 0 {
		return errors.New("enrollment requires a valid project ID, a clean absolute state path and the unprivileged service account")
	}
	if err := p.checkUsage(time.Now()); err != nil {
		return err
	}
	if err := siwc.ValidateModelSlug(p.Subscription.Model); err != nil {
		return errors.New("enrollment requires an approved -model")
	}
	scope, err := publish.ResolveStandingScope(p.Scope, p.AllowedPaths)
	if err != nil {
		return err
	}
	p.Scope = scope
	profilesDir := filepath.Join(stateDir, "profiles")
	for _, dir := range []string{stateDir, profilesDir} {
		if err := checkStrictPrivateDir(dir); err != nil {
			return fmt.Errorf("enrollment requires a private daemon directory %q: %w", dir, err)
		}
	}
	profilePath := filepath.Join(profilesDir, project+".json")
	policies := filepath.Join(stateDir, "standing")
	policyDir := filepath.Join(policies, project)
	checkNew := func() error {
		for _, path := range []string{profilePath, policyDir} {
			if _, err := os.Lstat(path); err == nil {
				return fmt.Errorf("enrollment would replace existing authorization at %q", path)
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		_, err := control.Request(ctx, stateDir, http.MethodGet, "/projects/"+project, nil)
		var apiErr *control.APIError
		if err == nil {
			return fmt.Errorf("project %q is already registered", project)
		}
		if errors.As(err, &apiErr) && apiErr.Code == control.ErrCodeProjectNotFound {
			return nil
		}
		return fmt.Errorf("check existing project registration: %w", err)
	}
	if err := checkNew(); err != nil {
		return err
	}

	raw, err := control.Request(ctx, stateDir, http.MethodGet, "/status", nil)
	if err != nil {
		return err
	}
	var status control.Status
	if json.Unmarshal(raw, &status) != nil || !filepath.IsAbs(status.SecretsDir) || filepath.Clean(status.SecretsDir) != status.SecretsDir {
		return errors.New("the daemon must have its service secrets directory configured")
	}
	p.AppKeyDir = filepath.Join(status.SecretsDir, "github-app")
	p.Subscription.StoreDir = filepath.Join(status.SecretsDir, "siwc")
	if p.Subscription.Registration == "" {
		p.Subscription.Registration = filepath.Join(filepath.Dir(stateDir), "standing", "siwc-registration.json")
	}
	if !filepath.IsAbs(p.Subscription.Registration) || filepath.Clean(p.Subscription.Registration) != p.Subscription.Registration {
		return errors.New("SIWC registration must be a clean absolute path")
	}

	repo, err := resolve(ctx, publish.Request{
		Repository: p.Repository, AppID: p.AppID, InstallationID: p.InstallationID, KeyDir: p.AppKeyDir,
	})
	if err != nil {
		return err
	}
	p.Repository, p.RepositoryID, p.TargetBranch = repo.FullName, repo.ID, repo.DefaultBranch
	summary := fmt.Sprintf(
		"Enroll standing project %q\n"+
			"  repository:    %s (GitHub ID %d)\n"+
			"  target branch: %q (current default; recorded in the grant)\n"+
			"  source:        host HTTPS fetch using a single-repository, read-only GitHub token for each job\n"+
			"  GitHub scope:  App %d, installation %d; this repository only (Metadata read, Contents write, Pull requests write)\n"+
			"  proposal scope: %s\n"+
			"  allowance:     %d attempts, expires %s\n"+
			"  subscription:  %s, included usage only; confirm credit use, automatic reload and paid overage are off\n"+
			"  activation:    registered paused; explicit resume required\n",
		project, p.Repository, p.RepositoryID, p.TargetBranch, p.AppID, p.InstallationID,
		describeStandingScope(p.Scope, p.AllowedPaths), p.MaxAttempts, p.ExpiresAt.Format(time.RFC3339), p.Subscription.Model)
	approved, err := confirm(summary, "enroll "+project)
	if err != nil {
		return err
	}
	if !approved {
		return errors.New("standing enrollment was not approved")
	}
	if err := p.checkUsage(time.Now()); err != nil {
		return err
	}
	if err := checkNew(); err != nil {
		return err
	}

	if err := os.Mkdir(policies, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := checkStrictPrivateDir(policies); err != nil {
		return err
	}
	if err := os.Mkdir(policyDir, 0o700); err != nil {
		return err
	}
	policyPath := filepath.Join(policyDir, "policy.json")
	policyBytes, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := writePrivateFileAtomic(policyPath, policyBytes, true, nil, 0); err != nil {
		return err
	}
	// The profile and registered pin must not reference an unsynced policy.
	for _, dir := range []string{policies, stateDir} {
		f, err := os.Open(dir)
		if err != nil {
			return err
		}
		if err := errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	profileBytes, err := json.Marshal(projectGrant{Mode: "standing", Policy: policyPath, SHA256: fmt.Sprintf("%x", sha256.Sum256(policyBytes))})
	if err != nil {
		return err
	}
	if err := writePrivateFileAtomic(profilePath, profileBytes, true, nil, 0); err != nil {
		return err
	}
	_, err = control.Request(ctx, stateDir, http.MethodPost, "/projects", map[string]string{
		"id": project, "enrollment_sha256": fmt.Sprintf("%x", sha256.Sum256(profileBytes)),
	})
	if err != nil {
		return fmt.Errorf("authorization saved, but paused registration was not confirmed; inspect project %q: %w", project, err)
	}
	return nil
}
