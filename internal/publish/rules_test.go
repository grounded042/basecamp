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

func TestOwnerReviewRuleset(t *testing.T) {
	const repo = "/repos/owner/repo"
	const repository = `{"id":7,"full_name":"owner/repo","default_branch":"main","owner":{"id":91,"type":"User"}}`
	const approval = `{"type":"pull_request","ruleset_id":3,"parameters":{"required_approving_review_count":1}}`
	const ci = `{"type":"required_status_checks","ruleset_id":2,"parameters":{"required_status_checks":[{"context":"checks/test","integration_id":42}]}}`
	const signatures = `{"type":"required_signatures","ruleset_id":2}`
	const ownerBypass = `[{"actor_type":"User","actor_id":91,"bypass_mode":"pull_request"}]`
	const ownerRules = `[{"type":"pull_request","parameters":{"required_approving_review_count":1}}]`
	const effective = "[" + approval + "," + ci + "," + signatures + "]"

	for _, tc := range []struct {
		name   string
		change func(*Request, map[string]string)
		ok     bool
	}{
		{name: "review exception with independent CI and signatures", ok: true},
		{name: "explicit opt-in required", change: func(r *Request, _ map[string]string) {
			r.OwnerReviewRulesetID = 0
		}},
		{name: "pinned ruleset must be effective", change: func(r *Request, _ map[string]string) {
			r.OwnerReviewRulesetID = 4
		}},
		{name: "organization repository", change: func(_ *Request, responses map[string]string) {
			responses[repo] = strings.Replace(repository, "User", "Organization", 1)
		}},
		{name: "another repository", change: func(_ *Request, responses map[string]string) {
			responses[repo] = strings.Replace(repository, `"id":7`, `"id":8`, 1)
		}},
		{name: "missing owner ID", change: func(_ *Request, responses map[string]string) {
			responses[repo] = strings.Replace(repository, `"id":91,`, "", 1)
		}},
		{name: "another user's bypass", change: func(_ *Request, responses map[string]string) {
			path := repo + "/rulesets/3"
			responses[path] = strings.Replace(responses[path], "91", "92", 1)
		}},
		{name: "repository role bypass", change: func(_ *Request, responses map[string]string) {
			path := repo + "/rulesets/3"
			responses[path] = strings.Replace(responses[path], "User", "RepositoryRole", 1)
		}},
		{name: "App bypass", change: func(_ *Request, responses map[string]string) {
			path := repo + "/rulesets/3"
			responses[path] = strings.Replace(responses[path], ownerBypass, `[{"actor_type":"Integration","actor_id":5,"bypass_mode":"pull_request"}]`, 1)
		}},
		{name: "always bypass", change: func(_ *Request, responses map[string]string) {
			path := repo + "/rulesets/3"
			responses[path] = strings.Replace(responses[path], `"bypass_mode":"pull_request"`, `"bypass_mode":"always"`, 1)
		}},
		{name: "another actor on the review ruleset", change: func(_ *Request, responses map[string]string) {
			path := repo + "/rulesets/3"
			responses[path] = strings.Replace(responses[path], ownerBypass, `[{"actor_type":"User","actor_id":91,"bypass_mode":"pull_request"},{"actor_type":"User","actor_id":92,"bypass_mode":"pull_request"}]`, 1)
		}},
		{name: "hidden CI bypass list", change: func(_ *Request, responses map[string]string) {
			path := repo + "/rulesets/2"
			responses[path] = strings.Replace(responses[path], "[]", "null", 1)
		}},
		{name: "CI ruleset bypass", change: func(_ *Request, responses map[string]string) {
			path := repo + "/rulesets/2"
			responses[path] = strings.Replace(responses[path], "[]", `[{"actor_type":"Integration","actor_id":90}]`, 1)
		}},
		{name: "extra rule in the review ruleset detail", change: func(_ *Request, responses map[string]string) {
			path := repo + "/rulesets/3"
			responses[path] = strings.Replace(responses[path], ownerRules, strings.TrimSuffix(ownerRules, "]")+`,{"type":"required_signatures"}]`, 1)
		}},
		{name: "CI rule appears in the review ruleset", change: func(_ *Request, responses map[string]string) {
			responses[repo+"/rules/branches/main"] = strings.Replace(effective, ci, strings.Replace(ci, `"ruleset_id":2`, `"ruleset_id":3`, 1), 1)
		}},
		{name: "review count differs from ruleset detail", change: func(_ *Request, responses map[string]string) {
			responses[repo+"/rules/branches/main"] = strings.Replace(effective, `"required_approving_review_count":1`, `"required_approving_review_count":0`, 1)
		}},
		{name: "signatures absent", change: func(_ *Request, responses map[string]string) {
			responses[repo+"/rules/branches/main"] = "[" + approval + "," + ci + "]"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := map[string]string{
				repo:                          repository,
				repo + "/rules/branches/main": effective,
				repo + "/rulesets/2":          `{"id":2,"target":"branch","enforcement":"active","bypass_actors":[]}`,
				repo + "/rulesets/3":          `{"id":3,"target":"branch","enforcement":"active","bypass_actors":` + ownerBypass + `,"rules":` + ownerRules + `}`,
			}
			request := Request{Repository: "owner/repo", RepositoryID: 7, AppID: 5, CIAppID: 42, Check: "checks/test", OwnerReviewRulesetID: 3}
			if tc.change != nil {
				tc.change(&request, responses)
			}
			api := githubAPI{client: &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				body, ok := responses[r.URL.Path]
				if !ok || r.Method != http.MethodGet {
					t.Fatalf("unexpected policy route %q %q", r.Method, r.URL.Path)
				}
				return jsonReply(200, body), nil
			})}}
			var policy protectionCheck
			if err := policy.verify(context.Background(), api, repo, "synthetic", request); (err == nil) != tc.ok {
				t.Fatalf("policy verification returned %v", err)
			}
		})
	}
}
