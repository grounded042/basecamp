package publish

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

func (g githubAPI) verifyProtection(ctx context.Context, repo, token string, appID int64, check string, ciApp int64) error {
	var rules []struct {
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
	if err := g.call(ctx, http.MethodGet, repo+"/rules/branches/main", token, 200, nil, &rules); err != nil {
		return err
	}
	var review, statusCheck bool
	verified := make(map[int64]bool)
	for _, rule := range rules {
		if rule.RulesetID <= 0 {
			return errors.New("an effective main rule has no verifiable ruleset")
		}
		if !verified[rule.RulesetID] {
			if err := g.verifyBypass(ctx, repo, token, rule.RulesetID, appID); err != nil {
				return err
			}
			verified[rule.RulesetID] = true
		}
		switch rule.Type {
		case "pull_request":
			review = review || rule.Parameters.Approvals > 0
		case "required_status_checks":
			for _, required := range rule.Parameters.Checks {
				statusCheck = statusCheck || (required.Context == check && required.Integration == ciApp)
			}
		}
	}
	if !review || !statusCheck {
		return errors.New("main lacks a required approving review or the expected CI check from its reviewed App")
	}
	return nil
}

func (g githubAPI) verifyBypass(ctx context.Context, repo, token string, rulesetID, appID int64) error {
	var ruleset struct {
		ID          int64  `json:"id"`
		Target      string `json:"target"`
		Enforcement string `json:"enforcement"`
		Bypass      []struct {
			Type string `json:"actor_type"`
			ID   int64  `json:"actor_id"`
		} `json:"bypass_actors"`
	}
	path := fmt.Sprintf("%s/rulesets/%d?includes_parents=true", repo, rulesetID)
	if err := g.call(ctx, http.MethodGet, path, token, 200, nil, &ruleset); err != nil {
		return err
	}
	if ruleset.ID != rulesetID || ruleset.Target != "branch" || ruleset.Enforcement != "active" || ruleset.Bypass == nil {
		return errors.New("cannot verify the active ruleset and complete bypass list for main")
	}
	for _, actor := range ruleset.Bypass {
		if actor.Type != "Integration" || actor.ID <= 0 || actor.ID == appID {
			return errors.New("cannot establish that the publishing App has no main ruleset bypass")
		}
	}
	return nil
}
