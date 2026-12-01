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
	} `json:"bypass_actors"`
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
	var review, statusCheck bool
	verified := make(map[int64]struct{})
	snapshot := make([]string, 0, len(rules))
	for _, raw := range rules {
		var rule branchRule
		if err := json.Unmarshal(raw, &rule); err != nil || rule.Type == "" || rule.RulesetID <= 0 {
			return errors.New("an effective main rule has no verifiable ruleset")
		}
		snapshot = append(snapshot, string(raw))
		if _, ok := verified[rule.RulesetID]; !ok {
			detail, err := g.verifiedRuleset(ctx, repo, token, r.OwnerGH, rule.RulesetID, r.AppID)
			if err != nil {
				return err
			}
			snapshot = append(snapshot, string(detail))
			verified[rule.RulesetID] = struct{}{}
		}
		switch rule.Type {
		case "pull_request":
			review = review || rule.Parameters.Approvals > 0
		case "required_status_checks":
			for _, required := range rule.Parameters.Checks {
				statusCheck = statusCheck || (required.Context == r.Check && required.Integration == r.CIAppID)
			}
		}
	}
	if !review || !statusCheck {
		return errors.New("main lacks a required approving review or the expected CI check from its reviewed App")
	}
	slices.Sort(snapshot)
	current := sha256.Sum256([]byte(strings.Join(snapshot, "\n")))
	if p.initial != [sha256.Size]byte{} && p.initial != current {
		return errors.New("effective main rules or ruleset details changed during publishing")
	}
	p.initial = current
	return nil
}

func (g githubAPI) verifiedRuleset(ctx context.Context, repo, token, ownerGH string, rulesetID, appID int64) (json.RawMessage, error) {
	path := fmt.Sprintf("%s/rulesets/%d?includes_parents=true", repo, rulesetID)
	var raw json.RawMessage
	if ownerGH != "" {
		if err := readOwnerRuleset(ctx, ownerGH, path, &raw); err != nil {
			return nil, err
		}
	} else if err := g.call(ctx, http.MethodGet, path, token, http.StatusOK, nil, &raw); err != nil {
		return nil, err
	}
	var ruleset rulesetDetails
	if err := json.Unmarshal(raw, &ruleset); err != nil {
		return nil, errors.New("received an unreadable main ruleset")
	}
	if ruleset.ID != rulesetID || ruleset.Target != "branch" || ruleset.Enforcement != "active" || ruleset.Bypass == nil {
		return nil, errors.New("cannot verify the active ruleset and complete bypass list for main")
	}
	for _, actor := range ruleset.Bypass {
		if actor.Type != "Integration" || actor.ID <= 0 || actor.ID == appID {
			return nil, errors.New("cannot establish that the publishing App has no main ruleset bypass")
		}
	}
	return raw, nil
}
