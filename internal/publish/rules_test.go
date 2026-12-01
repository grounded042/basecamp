package publish

import (
	"context"
	"net/http"
	"strings"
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
			var protection protectionCheck
			err := protection.verify(context.Background(), api, "/repos/owner/repo", "synthetic",
				Request{AppID: 5, Check: "checks/test", CIAppID: 42})
			if (err == nil) != tc.ok {
				t.Fatalf("policy verification returned %v", err)
			}
		})
	}
}

func TestProtectionReadsBeyondFirstPage(t *testing.T) {
	const repo = "/repos/owner/repo"
	const firstRule = `{"type":"deletion","ruleset_id":1}`
	firstPage := "[" + strings.TrimSuffix(strings.Repeat(firstRule+",", 100), ",") + "]"
	for _, tc := range []struct {
		name, laterPage, bypass string
		laterStatus             int
		nextLink, ok            bool
	}{
		{"complete", effectiveRulesFixture, "[]", 200, false, true},
		{"short page with next link", effectiveRulesFixture, "[]", 200, true, true},
		{"hidden bypass on second page", effectiveRulesFixture, "null", 200, false, false},
		{"second page unavailable", "{}", "[]", 502, false, false},
		{"null page", "null", "[]", 200, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pages []string
			api := githubAPI{client: &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case repo + "/rules/branches/main":
					page := r.URL.Query().Get("page")
					pages = append(pages, page)
					if r.URL.Query().Get("per_page") != "100" {
						t.Fatal("unexpected page size")
					}
					if page == "1" {
						if tc.nextLink {
							response := jsonReply(200, "["+firstRule+"]")
							response.Header.Set("Link", `<https://another.invalid/rules?page=2>; rel="next"`)
							return response, nil
						}
						return jsonReply(200, firstPage), nil
					}
					if page == "2" {
						return jsonReply(tc.laterStatus, tc.laterPage), nil
					}
				case repo + "/rulesets/1":
					return jsonReply(200, `{"id":1,"target":"branch","enforcement":"active","bypass_actors":[]}`), nil
				case repo + "/rulesets/2":
					return jsonReply(200, `{"id":2,"target":"branch","enforcement":"active","bypass_actors":`+tc.bypass+`}`), nil
				}
				t.Fatalf("unexpected policy route %q", r.URL.String())
				return nil, nil
			})}}
			var protection protectionCheck
			err := protection.verify(context.Background(), api, repo, "synthetic",
				Request{AppID: 5, Check: "checks/test", CIAppID: 42})
			if (err == nil) != tc.ok || strings.Join(pages, ",") != "1,2" {
				t.Fatalf("policy verification returned %v after pages %v", err, pages)
			}
		})
	}
}
