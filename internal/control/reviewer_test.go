package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grounded042/basecamp/internal/execution"
)

func TestParseFindings(t *testing.T) {
	low := `{"severity":"low","side":"head","file":"a.go","line":1,"explanation":"problem","correction":"fix"}`
	high := strings.Replace(low, `"low"`, `"high"`, 1)
	wrap := func(content string) string { return `{"findings":[` + content + `]}` }
	got, err := ParseFindings([]byte(wrap(low + "," + high)))
	if err != nil || len(got) != 2 || got[0].Severity != "high" || got[1].Severity != "low" {
		t.Fatalf("findings = %+v, %v", got, err)
	}
	if got, err := ParseFindings([]byte(wrap(""))); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty findings = %+v, %v", got, err)
	}
	for _, data := range []string{
		`{"findings":null}`, `{"findings":[],"merge":true}`, wrap(low) + ` {}`, "diff --git a/a b/a",
		wrap(strings.Replace(low, "a.go", "../a.go", 1)), wrap(strings.Replace(low, "a.go", "/a.go", 1)),
		wrap(strings.Replace(low, `"line":1`, `"line":0`, 1)),
		wrap(strings.Replace(low, `"fix"`, `"\u001b[31munsafe"`, 1)),
		wrap(strings.Replace(low, `"fix"`, `"\u202eunsafe"`, 1)),
		wrap(strings.Repeat(low+",", 20) + low), strings.Repeat(" ", MaxFindingsBytes) + wrap(""),
	} {
		if _, err := ParseFindings([]byte(data)); err == nil {
			t.Errorf("accepted malformed findings: %.120q", data)
		}
	}
}

type reviewFixture struct {
	standingFixture
	runReview func(context.Context, Job) (*Review, error)
}

func (r reviewFixture) Run(ctx context.Context, _ Project, j Job, _ func(string) error) (*Review, error) {
	return r.runReview(ctx, j)
}

func (r reviewFixture) ReviewFreshness(context.Context, Job) string { return "stale" }

func TestIndependentReviewControl(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name := "complete"
		if canceled {
			name = "cancel_after_admission"
		}
		t.Run(name, func(t *testing.T) {
			const id = "333333333333333333333333"
			original := Job{ID: id, Project: "demo", Task: "trusted task", Status: Succeeded, Standing: true,
				Repository: "owner/repo", RepositoryID: 7, Review: &Review{Kind: "draft"}}
			state := snapshot{Version: 1, Projects: map[string]Project{"demo": {ID: "demo", Pin: "fixture"}}, Jobs: map[string]Job{id: original}}
			s := &server{dir: shortTestDir(t), state: state, fault: make(chan error, 1)}
			attempts := 0
			s.runner = reviewFixture{runReview: func(ctx context.Context, j Job) (*Review, error) {
				if j.Task != original.Task || j.PublishBranch != "" || j.ReviewRequest == nil ||
					j.ReviewRequest.OriginalJob != id || j.ReviewRequest.Criteria != "trusted criteria" {
					t.Fatalf("bad review request: %+v", j)
				}
				if err := execution.Admit(ctx, func() error { attempts++; return nil }); err != nil {
					return nil, err
				}
				if err := execution.Mark(ctx, execution.Admission, execution.Passed); err != nil {
					return nil, err
				}
				// Even an unexpected publication event cannot create a draft result on a review job.
				if err := execution.Record(ctx, execution.Event{Stage: execution.Draft, Outcome: execution.Passed, PullRequest: 123}); err != nil {
					return nil, err
				}
				if canceled {
					if _, err := s.cancel(j.Project, j.ID); err != nil {
						return nil, err
					}
				}
				return &Review{Kind: "independent", Report: &PRReview{PullRequest: 5, Findings: []Finding{}}}, nil
			}}
			if _, err := s.submit("other", "", &ReviewRequest{OriginalJob: id, Criteria: "criteria"}); err == nil {
				t.Fatal("accepted an unrelated project")
			}
			if _, err := s.submit("demo", "", &ReviewRequest{OriginalJob: id, Criteria: "   "}); err == nil {
				t.Fatal("accepted empty owner criteria")
			}
			j, err := s.submit("demo", "", &ReviewRequest{OriginalJob: id, Criteria: "trusted criteria"})
			if err != nil || !s.runNext(t.Context()) || attempts != 1 || s.runNext(t.Context()) {
				t.Fatalf("review did not run exactly once: %v, attempts %d", err, attempts)
			}
			persisted, err := load(s.dir)
			if err != nil {
				t.Fatal(err)
			}
			got := persisted.Jobs[j.ID]
			if canceled {
				if got.Status != Canceled || got.Review != nil {
					t.Fatalf("canceled review retained a result: %+v", got)
				}
				return
			}
			if got.Status != Succeeded || got.Review == nil || got.Review.Kind != "independent" || got.Review.Report.Freshness != "" {
				t.Fatalf("invalid persisted review: %+v", got)
			}
			w := httptest.NewRecorder()
			s.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/projects/demo/jobs/"+j.ID, nil))
			var inspected Job
			if err := json.Unmarshal(w.Body.Bytes(), &inspected); err != nil || inspected.Review == nil || inspected.Review.Report.Freshness != "stale" || s.state.Jobs[j.ID].Review.Report.Freshness != "" {
				t.Fatalf("inspection did not expose transient staleness: %s", w.Body.String())
			}
			if _, err := s.submit("demo", "", &ReviewRequest{OriginalJob: j.ID, Criteria: "criteria"}); err == nil {
				t.Fatal("accepted review of review")
			}
		})
	}
}
