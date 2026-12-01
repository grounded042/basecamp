package publish

import (
	"context"
	"net/http"
	"testing"
)

const effectiveRulesFixture = `[
 {"type":"pull_request","ruleset_id":1,"parameters":{"required_approving_review_count":1}},
 {"type":"required_status_checks","ruleset_id":2,"parameters":{"required_status_checks":[{"context":"checks/test","integration_id":42}]}}
]`

func TestProtectionGate(t *testing.T) {
	for _, tc := range []struct {
		name, rules, bypass string
		ok                  bool
	}{
		{"verified", effectiveRulesFixture, `,"bypass_actors":[]`, true},
		{"other app", effectiveRulesFixture, `,"bypass_actors":[{"actor_type":"Integration","actor_id":999}]`, true},
		{"bypass data omitted", effectiveRulesFixture, "", false},
		{"bypass data null", effectiveRulesFixture, `,"bypass_actors":null`, false},
		{"app bypass", effectiveRulesFixture, `,"bypass_actors":[{"actor_type":"Integration","actor_id":5}]`, false},
		{"ambiguous actor", effectiveRulesFixture, `,"bypass_actors":[{"actor_type":"RepositoryRole","actor_id":5}]`, false},
		{"no rules", `[]`, `,"bypass_actors":[]`, false},
		{"no approval", `[{"type":"required_status_checks","ruleset_id":2,"parameters":{"required_status_checks":[{"context":"checks/test","integration_id":42}]}}]`, `,"bypass_actors":[]`, false},
		{"no check", `[{"type":"pull_request","ruleset_id":1,"parameters":{"required_approving_review_count":1}}]`, `,"bypass_actors":[]`, false},
		{"unpinned check source", `[{"type":"pull_request","ruleset_id":1,"parameters":{"required_approving_review_count":1}},
{"type":"required_status_checks","ruleset_id":2,"parameters":{"required_status_checks":[{"context":"checks/test"}]}}]`, `,"bypass_actors":[]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := githubAPI{client: &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet {
					t.Fatal("policy verification attempted a write")
				}
				switch r.URL.Path {
				case "/repos/owner/repo/rules/branches/main":
					return jsonReply(200, tc.rules), nil
				case "/repos/owner/repo/rulesets/1":
					return jsonReply(200, `{"id":1,"target":"branch","enforcement":"active"`+tc.bypass+`}`), nil
				case "/repos/owner/repo/rulesets/2":
					return jsonReply(200, `{"id":2,"target":"branch","enforcement":"active"`+tc.bypass+`}`), nil
				default:
					t.Fatalf("unexpected policy route %q", r.URL.Path)
					return nil, nil
				}
			})}}
			err := api.verifyProtection(context.Background(), "/repos/owner/repo", "synthetic", 5, "checks/test", 42)
			if (err == nil) != tc.ok {
				t.Fatalf("policy verification returned %v", err)
			}
		})
	}
}
