package publish

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

type branchRule struct {
	Type       string `json:"type"`
	RulesetID  int64  `json:"ruleset_id"`
	Parameters struct {
		Approvals int `json:"required_approving_review_count"`
		Checks    []struct {
			Context     string `json:"context"`
			Integration int64  `json:"integration_id"`
		} `json:"required_status_checks"`
	} `json:"parameters"`
}

type rulesetDetails struct {
	ID          int64  `json:"id"`
	Target      string `json:"target"`
	Enforcement string `json:"enforcement"`
	Bypass      []struct {
		Type string `json:"actor_type"`
		ID   int64  `json:"actor_id"`
		Mode string `json:"bypass_mode"`
	} `json:"bypass_actors"`
	Rules []branchRule `json:"rules"`
}

type protectionCheck struct {
	initial [sha256.Size]byte
}

func (g githubAPI) mainRules(ctx context.Context, repo, token string) ([]json.RawMessage, error) {
	const pageSize, maxPages = 100, 10
	var rules []json.RawMessage
	for page := 1; page <= maxPages; page++ {
		var part []json.RawMessage
		path := fmt.Sprintf("%s/rules/branches/main?per_page=%d&page=%d", repo, pageSize, page)
		headers, err := g.callWithHeaders(ctx, http.MethodGet, path, token, http.StatusOK, nil, &part)
		if err != nil {
			return nil, err
		}
		if part == nil || len(part) > pageSize {
			return nil, errors.New("unexpected GitHub page of effective main rules")
		}
		rules = append(rules, part...)
		// Use the next-page signal, but keep page requests at the fixed GitHub endpoint.
		if len(part) < pageSize && !strings.Contains(strings.Join(headers.Values("Link"), ","), `rel="next"`) {
			return rules, nil
		}
	}
	return nil, errors.New("effective main rules exceeded the page limit")
}

func (p *protectionCheck) verify(ctx context.Context, g githubAPI, repo, token string, r Request) error {
	rules, err := g.mainRules(ctx, repo, token)
	if err != nil {
		return err
	}
	var ownerID int64
	if r.OwnerReviewRulesetID > 0 {
		ownerID, err = g.personalRepositoryOwner(ctx, repo, token, r)
		if err != nil {
			return err
		}
	}
	var review, statusCheck, signedCommits bool
	verified := make(map[int64]struct{})
	snapshot := make([]string, 0, len(rules))
	for _, raw := range rules {
		var rule branchRule
		if err := json.Unmarshal(raw, &rule); err != nil || rule.Type == "" || rule.RulesetID <= 0 {
			return errors.New("an effective main rule has no verifiable ruleset")
		}
		ownerReview := rule.RulesetID == r.OwnerReviewRulesetID
		if ownerReview && rule.Type != "pull_request" {
			return errors.New("the owner review exception may only apply to the pull request rule")
		}
		snapshot = append(snapshot, string(raw))
		if _, ok := verified[rule.RulesetID]; !ok {
			detail, err := g.verifiedRuleset(ctx, repo, token, r, rule, ownerID)
			if err != nil {
				return err
			}
			snapshot = append(snapshot, string(detail))
			verified[rule.RulesetID] = struct{}{}
		}
		switch rule.Type {
		case "pull_request":
			review = review || (rule.Parameters.Approvals > 0 && (ownerID == 0 || ownerReview))
		case "required_signatures":
			signedCommits = true
		case "required_status_checks":
			for _, required := range rule.Parameters.Checks {
				statusCheck = statusCheck || (required.Context == r.Check && required.Integration == r.CIAppID)
			}
		}
	}
	if !review || !statusCheck {
		return errors.New("main lacks a required approving review or the expected CI check from its reviewed App")
	}
	if ownerID != 0 && !signedCommits {
		return errors.New("the owner review exception requires a separate signed-commit rule")
	}
	slices.Sort(snapshot)
	current := sha256.Sum256([]byte(strings.Join(snapshot, "\n")))
	if p.initial != [sha256.Size]byte{} && p.initial != current {
		return errors.New("effective main rules or ruleset details changed during publishing")
	}
	p.initial = current
	return nil
}

func (g githubAPI) personalRepositoryOwner(ctx context.Context, repo, token string, r Request) (int64, error) {
	var repository struct {
		ID            int64  `json:"id"`
		Name          string `json:"full_name"`
		DefaultBranch string `json:"default_branch"`
		Owner         struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"owner"`
	}
	if err := g.call(ctx, http.MethodGet, repo, token, http.StatusOK, nil, &repository); err != nil {
		return 0, err
	}
	if repository.ID != r.RepositoryID || repository.Name != r.Repository || repository.DefaultBranch != "main" ||
		repository.Owner.Type != "User" || repository.Owner.ID <= 0 {
		return 0, errors.New("the owner review exception requires the pinned personal repository with main as its default branch")
	}
	return repository.Owner.ID, nil
}

func (g githubAPI) verifiedRuleset(ctx context.Context, repo, token string, r Request, rule branchRule, ownerID int64) (json.RawMessage, error) {
	path := fmt.Sprintf("%s/rulesets/%d?includes_parents=true", repo, rule.RulesetID)
	var raw json.RawMessage
	if r.OwnerGH != "" {
		if err := readOwnerRuleset(ctx, r.OwnerGH, path, &raw); err != nil {
			return nil, err
		}
	} else if err := g.call(ctx, http.MethodGet, path, token, http.StatusOK, nil, &raw); err != nil {
		return nil, err
	}
	var ruleset rulesetDetails
	if err := json.Unmarshal(raw, &ruleset); err != nil {
		return nil, errors.New("received an unreadable main ruleset")
	}
	if ruleset.ID != rule.RulesetID || ruleset.Target != "branch" || ruleset.Enforcement != "active" || ruleset.Bypass == nil {
		return nil, errors.New("cannot verify the active ruleset and complete bypass list for main")
	}
	if ownerID != 0 {
		if ruleset.ID == r.OwnerReviewRulesetID {
			if len(ruleset.Rules) != 1 || ruleset.Rules[0].Type != "pull_request" ||
				rule.Parameters.Approvals <= 0 || ruleset.Rules[0].Parameters.Approvals != rule.Parameters.Approvals {
				return nil, errors.New("the owner review ruleset must contain only the effective required approval rule")
			}
			if len(ruleset.Bypass) != 1 || ruleset.Bypass[0].Type != "User" ||
				ruleset.Bypass[0].ID != ownerID || ruleset.Bypass[0].Mode != "pull_request" {
				return nil, errors.New("the review ruleset must allow only the repository owner's pull request bypass")
			}
		} else if len(ruleset.Bypass) != 0 {
			return nil, errors.New("all other main rulesets must have empty bypass lists with the owner review exception")
		}
		return raw, nil
	}
	for _, actor := range ruleset.Bypass {
		if actor.Type != "Integration" || actor.ID <= 0 || actor.ID == r.AppID {
			return nil, errors.New("cannot establish that the publishing App has no main ruleset bypass")
		}
	}
	return raw, nil
}
