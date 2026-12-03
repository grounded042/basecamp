// Package publish prepares and publishes reviewed patches from the trusted host.
package publish

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/gitinput"
)

type Request struct {
	Repository, Source, Base, JobID, Check, PatchFile, PatchSHA256, KeyFile string
	RepositoryID, AppID, InstallationID, CIAppID                            int64
	Keychain, OwnerGH                                                       string
	OwnerReviewRulesetID                                                    int64
	VerifyOnly                                                              bool
}

type Result struct {
	Branch      string
	PullRequest int64
}

var (
	repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
	jobIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

func Publish(ctx context.Context, r Request) (Result, error) {
	return newGitHubAPI().publish(ctx, "/usr/bin/git", r)
}

// ValidateTarget rejects an incomplete publishing target before worker admission.
func ValidateTarget(r Request) error {
	if r.OwnerReviewRulesetID < 0 {
		return errors.New("expected a positive ruleset ID for the optional owner review exception")
	}
	if !repositoryPattern.MatchString(r.Repository) ||
		r.AppID <= 0 || r.InstallationID <= 0 || r.RepositoryID <= 0 || r.CIAppID <= 0 || r.CIAppID == r.AppID ||
		strings.TrimSpace(r.Check) == "" || strings.IndexFunc(r.Check, unicode.IsControl) >= 0 {
		return errors.New("expected repository identities and a required check from an independent CI App")
	}
	return nil
}

func (g githubAPI) publish(ctx context.Context, git string, r Request) (_ Result, err error) {
	if err := ValidateTarget(r); err != nil {
		return Result{}, err
	}
	if r.VerifyOnly && (r.Source != "" || r.Base != "" || r.JobID != "" || r.PatchFile != "" || r.PatchSHA256 != "") {
		return Result{}, errors.New("App verification does not accept source, patch, base, or job inputs")
	}
	if (r.KeyFile != "" && r.Keychain != "") || (!filepath.IsAbs(r.KeyFile) && !filepath.IsAbs(r.Keychain)) {
		return Result{}, errors.New("select exactly one absolute signing source with -app-keychain or -app-key")
	}
	if r.OwnerGH != "" && !filepath.IsAbs(r.OwnerGH) {
		return Result{}, errors.New("supervised ruleset verification requires an absolute path to the trusted gh executable")
	}
	var prepared preparedPatch
	if !r.VerifyOnly {
		if !jobIDPattern.MatchString(r.JobID) || !filepath.IsAbs(r.Source) || !filepath.IsAbs(r.PatchFile) {
			return Result{}, errors.New("expected a unique job ID and absolute source and patch paths")
		}
		patch, err := readRegular(r.PatchFile, diskio.MaxPatch, false)
		if err != nil {
			return Result{}, errors.New("could not read a bounded, regular patch artifact")
		}
		prepared, err = preparePatch(ctx, git, r.Source, r.Base, patch, r.PatchSHA256)
		if err != nil {
			return Result{}, err
		}
	}
	jwt, err := appJWT(r, time.Now())
	if err != nil {
		return Result{}, err
	}
	repo := "/repos/" + r.Repository
	if err := g.verifyApp(ctx, r, repo, jwt); err != nil {
		return Result{}, err
	}
	token, err := g.installationToken(ctx, r, jwt)
	if token != "" {
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			if revokeErr := g.call(cleanup, http.MethodDelete, "/installation/token", token, 204, nil, nil); revokeErr != nil {
				err = errors.Join(err, errors.New("could not confirm GitHub installation token revocation"))
				return
			}
			if r.VerifyOnly && err == nil {
				if probeErr := g.call(cleanup, http.MethodGet, tokenReposPath, token, http.StatusUnauthorized, nil, nil); probeErr != nil {
					err = errors.New("GitHub did not confirm that the revoked installation token is unusable")
				}
			}
		}()
	}
	if err != nil {
		return Result{}, err
	}
	var protection protectionCheck
	if err := protection.verify(ctx, g, repo, token, r); err != nil {
		return Result{}, err
	}
	if r.VerifyOnly {
		return Result{}, nil
	}
	if err := g.verifyBase(ctx, repo, token, r.Base, prepared.baseTree); err != nil {
		return Result{}, err
	}
	branch := "basecamp/" + r.JobID
	var existing gitRef
	err = g.call(ctx, http.MethodGet, repo+"/git/ref/heads/"+branch, token, 200, nil, &existing)
	var status githubStatus
	if err == nil {
		return Result{}, errors.New("the job branch already exists")
	}
	if !errors.As(err, &status) || status.code != http.StatusNotFound {
		return Result{}, err
	}
	commit, err := g.createCommit(ctx, repo, token, r, prepared)
	if err != nil {
		return Result{}, err
	}
	// Confirm approval and CI rules and the pinned base immediately before
	// exposing the new commit as a repository branch.
	if err := protection.verify(ctx, g, repo, token, r); err != nil {
		return Result{}, err
	}
	if err := g.verifyBase(ctx, repo, token, r.Base, prepared.baseTree); err != nil {
		return Result{}, err
	}
	ref := "refs/heads/" + branch
	var created gitRef
	if err := g.call(ctx, http.MethodPost, repo+"/git/refs", token, 201,
		map[string]string{"ref": ref, "sha": commit}, &created); err != nil {
		return Result{}, err
	}
	if !created.matches(ref, commit) {
		return Result{}, errors.New("GitHub returned an unexpected branch after creation")
	}

	result := Result{Branch: branch}
	if err := protection.verify(ctx, g, repo, token, r); err != nil {
		return result, err
	}
	if err := g.verifyBase(ctx, repo, token, r.Base, prepared.baseTree); err != nil {
		return result, err
	}
	var published gitRef
	if err := g.call(ctx, http.MethodGet, repo+"/git/ref/heads/"+branch, token, 200, nil, &published); err != nil {
		return result, err
	}
	if !published.matches(ref, commit) {
		return result, errors.New("job branch changed before pull request creation")
	}
	body := map[string]any{
		"title": "Basecamp job " + r.JobID,
		"body":  "Patch validated against `" + r.Base + "`. Review the changes before merging.",
		"head":  branch,
		"base":  "main",
		"draft": true,
	}
	var pr struct {
		Number int64 `json:"number"`
		Draft  bool  `json:"draft"`
		Head   struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		} `json:"base"`
	}
	if err := g.call(ctx, http.MethodPost, repo+"/pulls", token, 201, body, &pr); err != nil {
		return result, err
	}
	if pr.Number <= 0 || !pr.Draft || pr.Head.Ref != branch || pr.Head.SHA != commit || pr.Base.Ref != "main" || pr.Base.SHA != r.Base {
		return result, errors.New("GitHub returned an unexpected draft pull request")
	}
	result.PullRequest = pr.Number
	return result, nil
}

type gitRef struct {
	Ref    string `json:"ref"`
	Object struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
	} `json:"object"`
}

func (r gitRef) matches(ref, sha string) bool {
	return r.Ref == ref && r.Object.Type == "commit" && r.Object.SHA == sha
}

type gitCommit struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
	Parents []struct {
		SHA string `json:"sha"`
	} `json:"parents"`
}

func (g githubAPI) verifyBase(ctx context.Context, repo, token, base, tree string) error {
	var head gitRef
	if err := g.call(ctx, http.MethodGet, repo+"/git/ref/heads/main", token, 200, nil, &head); err != nil {
		return err
	}
	if !head.matches("refs/heads/main", base) {
		return errors.New("GitHub main does not match the expected base commit")
	}
	var commit gitCommit
	if err := g.call(ctx, http.MethodGet, repo+"/git/commits/"+base, token, 200, nil, &commit); err != nil {
		return err
	}
	if commit.SHA != base || commit.Tree.SHA != tree {
		return errors.New("local base tree does not match the GitHub commit")
	}
	return nil
}

func (g githubAPI) createCommit(ctx context.Context, repo, token string, r Request, p preparedPatch) (string, error) {
	entries := make([]map[string]any, len(p.entries))
	for i, entry := range p.entries {
		entries[i] = entry.apiEntry()
	}
	var tree struct {
		SHA string `json:"sha"`
	}
	if err := g.call(ctx, http.MethodPost, repo+"/git/trees", token, 201,
		map[string]any{"base_tree": p.baseTree, "tree": entries}, &tree); err != nil {
		return "", err
	}
	if tree.SHA != p.resultTree {
		return "", errors.New("GitHub created a tree that differs from the verified patch")
	}
	var commit gitCommit
	if err := g.call(ctx, http.MethodPost, repo+"/git/commits", token, 201, map[string]any{
		"message": "chore(basecamp): publish approved job " + r.JobID,
		"tree":    tree.SHA,
		"parents": []string{r.Base},
	}, &commit); err != nil {
		return "", err
	}
	if gitinput.ObjectFormat(commit.SHA) != "sha1" || commit.Tree.SHA != tree.SHA ||
		len(commit.Parents) != 1 || commit.Parents[0].SHA != r.Base {
		return "", fmt.Errorf("GitHub returned an unexpected commit for job %s", r.JobID)
	}
	return commit.SHA, nil
}
