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
	"strconv"
	"strings"
	"time"

	"github.com/grounded042/basecamp/internal/codex"
	"github.com/grounded042/basecamp/internal/control"
)

const mockTimeout = 10 * time.Second

type projectRunner struct {
	dir           string
	allowStanding bool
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
		profile.WorkerSeconds = int(mockTimeout.Seconds())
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
	profile.Repository, profile.ExpiresAt = p.Repository, p.ExpiresAt
	profile.AttemptLimit, profile.AttemptsUsed = p.MaxAttempts, used
	profile.InferenceRequests = codex.SubscriptionRequestLimit
	profile.WorkerSeconds = int(standingWorkerTimeout.Seconds())
	profile.Allowed = r.allowStanding && p.checkUsage(time.Now()) == nil && used < p.MaxAttempts
	return profile, nil
}

func (r projectRunner) Run(ctx context.Context, p control.Project, j control.Job, log func(string) error) (*control.Review, error) {
	grant, _, err := r.grant(p.ID, p.Pin)
	if err != nil {
		return nil, errors.Join(log("Registered project profile is unavailable."), err)
	}
	if grant.Mode == "mock" {
		return runControlMock(ctx, log)
	}
	if !r.allowStanding || ctx.Err() != nil {
		return nil, errors.Join(log("Standing execution is unavailable."), ctx.Err(), errors.New("standing execution refused"))
	}
	policy, dir, lock, err := loadPinnedStandingPolicy(grant.Policy, grant.SHA256)
	if err != nil {
		return nil, errors.Join(log("Standing policy could not be loaded or locked."), err)
	}
	defer lock.Close()
	if err := policy.checkUsage(time.Now()); err != nil {
		return nil, errors.Join(log("Standing authorization is unavailable or expired."), err)
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	var output draftOutput
	err = policy.executeJob(ctx, dir, j.Task, policy.Subscription.Action, nil,
		standingExecution{id: j.ID, status: log, output: &output, audit: io.Discard})
	review := output.review(policy.Repository)
	if err == nil && review == nil {
		err = errors.New("publisher did not report a draft")
	}
	if err != nil {
		err = errors.Join(err, log("Check the approved policy and review the job branch before retrying."))
	}
	return review, err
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

// Capture the pinned publisher's bounded stdout for its existing draft receipt.
// Raw child output and stderr never become part of the control service logs.
type draftOutput struct{ data bytes.Buffer }

func (o *draftOutput) Write(p []byte) (int, error) {
	_, _ = o.data.Write(p[:min(len(p), 4096-o.data.Len())])
	return len(p), nil
}

func (o *draftOutput) review(repo string) *control.Review {
	prefix := "Draft pull request https://github.com/" + repo + "/pull/"
	text := o.data.String()
	end := strings.LastIndexByte(text, '\n')
	if end < 0 {
		return nil
	}
	for line := range strings.SplitSeq(text[:end], "\n") {
		if tail, ok := strings.CutPrefix(line, prefix); ok {
			n, err := strconv.ParseUint(tail, 10, 64)
			if err == nil && n > 0 && strconv.FormatUint(n, 10) == tail {
				return &control.Review{Kind: "draft", URL: strings.TrimPrefix(line, "Draft pull request ")}
			}
		}
	}
	return nil
}
