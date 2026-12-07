package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/secretstore"
	"github.com/grounded042/basecamp/internal/siwc"
	"github.com/grounded042/basecamp/internal/tart"
)

const mockTimeout = 10 * time.Second

type projectRunner struct {
	dir           string
	secretsDir    string
	allowStanding bool
}

func (r projectRunner) Diagnostics() control.Diagnostics {
	d := control.Diagnostics{
		AllowStanding: r.allowStanding,
		SecretsDir:    r.secretsDir,
	}
	if r.secretsDir != "" {
		d.Credentials = &control.CredentialStatus{
			SIWC:         inspectCredentialMetadata(r.secretsDir, "siwc", "session.json"),
			GitHubAppKey: inspectCredentialMetadata(r.secretsDir, "github-app", "app-key.pem"),
		}
	}
	return d
}

// inspectCredentialMetadata performs a strictly read-only metadata check on a
// credential store path without reading secret contents or modifying disk state.
func inspectCredentialMetadata(root, subDir, fileName string) string {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root ||
		root == "/nix/store" || strings.HasPrefix(root, "/nix/store/") {
		return "unsafe"
	}
	checkDir := func(path string) (exists bool, safe bool) {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, true
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
			!privateOwner(info) || info.Mode()&secretstore.PermMask != secretstore.DirPerm ||
			secretstore.CheckNoACLPath(path) != nil {
			return true, false
		}
		return true, true
	}
	exists, safe := checkDir(root)
	if !safe {
		return "unsafe"
	}
	if !exists {
		return "not_enrolled"
	}
	subPath := filepath.Join(root, subDir)
	exists, safe = checkDir(subPath)
	if !safe {
		return "unsafe"
	}
	if !exists {
		return "not_enrolled"
	}
	filePath := filepath.Join(subPath, fileName)
	info, err := os.Lstat(filePath)
	if errors.Is(err, os.ErrNotExist) {
		return "not_enrolled"
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		!privateOwner(info) || info.Mode()&secretstore.PermMask != secretstore.FilePerm ||
		secretstore.CheckNoACLPath(filePath) != nil {
		return "unsafe"
	}
	return "present"
}

type projectGrant struct {
	Mode   string `json:"mode"`
	Policy string `json:"standing_policy,omitempty"`
	SHA256 string `json:"standing_sha256,omitempty"`
}

func (r projectRunner) grant(id, pin string) (projectGrant, string, error) {
	var grant projectGrant
	if !control.ValidID(id) || control.PrivateDir(r.dir) != nil {
		return grant, "", errors.New("project grants require an owner-only profiles directory")
	}
	f, err := openPrivate(filepath.Join(r.dir, id+".json"), os.O_RDONLY)
	if err != nil {
		return grant, "", errors.New("create an owner-only project profile before registering it")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || len(data) > 4096 || dec.Decode(&grant) != nil || dec.Decode(new(any)) != io.EOF {
		return grant, "", errors.New("invalid project profile")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if pin != "" && pin != digest {
		return grant, "", errors.New("project profile changed. Pause the project, clear pending jobs, and register it again")
	}
	if (grant.Mode == "mock" && grant.Policy == "" && grant.SHA256 == "") ||
		(grant.Mode == "standing" && filepath.IsAbs(grant.Policy) && hexDigest(grant.SHA256, 64)) {
		return grant, digest, nil
	}
	return grant, "", errors.New("profile must select mock or provide an absolute, SHA-256-pinned standing policy")
}

func (r projectRunner) Profile(id, pin string) (control.Profile, error) {
	grant, digest, err := r.grant(id, pin)
	if err != nil {
		return control.Profile{}, err
	}
	profile := control.Profile{Pin: digest, Mode: grant.Mode}
	if grant.Mode == "mock" {
		profile.Allowed = true
		secs := int(mockTimeout.Seconds())
		profile.MaxTaskSeconds = &secs
		return profile, nil
	}
	dir, err := standingDir(grant.Policy)
	if err != nil {
		return profile, err
	}
	p, err := readStandingPolicy(grant.Policy, dir, grant.SHA256)
	if err != nil {
		return profile, err
	}
	used, err := countAttempts(dir)
	if err != nil {
		return profile, errors.New("standing attempt ledger is unavailable")
	}
	profile.Repository, profile.RepositoryID, profile.TargetBranch, profile.ExpiresAt = p.Repository, p.RepositoryID, p.TargetBranch, p.ExpiresAt
	profile.Model = p.Subscription.Model
	profile.AttemptLimit, profile.AttemptsUsed = p.MaxAttempts, used
	if p.MaxInferenceRequests != nil && *p.MaxInferenceRequests > 0 {
		v := *p.MaxInferenceRequests
		profile.MaxInferenceRequests = &v
	}
	if p.MaxTaskSeconds != nil && *p.MaxTaskSeconds > 0 {
		v := *p.MaxTaskSeconds
		profile.MaxTaskSeconds = &v
	}
	profile.Allowed = r.allowStanding && p.checkUsage(time.Now()) == nil && siwc.ValidateModelSlug(p.Subscription.Model) == nil && used < p.MaxAttempts
	return profile, nil
}

func (r projectRunner) Run(ctx context.Context, p control.Project, j control.Job, log func(string) error) (*control.Review, error) {
	grant, _, err := r.grant(p.ID, p.Pin)
	if err != nil {
		return nil, execution.Finish(ctx, execution.Policy, execution.PolicyUnavailable, err)
	}
	if grant.Mode == "mock" {
		return runControlMock(ctx, log)
	}
	if !r.allowStanding || ctx.Err() != nil {
		return nil, execution.Finish(ctx, execution.Policy, execution.PolicyUnavailable,
			errors.Join(ctx.Err(), errors.New("standing execution refused")))
	}
	policy, dir, lock, err := loadPinnedStandingPolicy(grant.Policy, grant.SHA256)
	if err != nil {
		return nil, execution.Finish(ctx, execution.Policy, execution.PolicyUnavailable, err)
	}
	defer lock.Close()
	return nil, policy.executeJob(tart.WithStorageNotice(ctx, log), dir, j.Task, policy.Subscription.Action, nil,
		standingExecution{id: j.ID, recheck: func() error {
			if _, _, err := r.grant(p.ID, p.Pin); err != nil {
				return err
			}
			_, err := readStandingPolicy(grant.Policy, dir, grant.SHA256)
			return err
		}})
}

func runControlMock(ctx context.Context, log func(string) error) (*control.Review, error) {
	ctx, stop := context.WithTimeout(ctx, mockTimeout)
	defer stop()
	if err := log("Running the deterministic mock."); err != nil {
		return nil, err
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
	}
	if err := log("Mock review is ready."); err != nil {
		return nil, err
	}
	return &control.Review{Kind: "mock"}, nil
}
