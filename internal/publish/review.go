package publish

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/grounded042/basecamp/internal/gitinput"
)

// DraftRevision checks the recorded draft anonymously. No publishing credentials
// or mutations are needed. The base tip can move independently of StartCommit.
func DraftRevision(ctx context.Context, a TaskAssignment, number int64, head string) (base string, matches bool, err error) {
	return newGitHubAPI().draftRevision(ctx, a, number, head)
}

func (g githubAPI) draftRevision(ctx context.Context, a TaskAssignment, number int64, head string) (string, bool, error) {
	if err := ValidateTaskAssignment(a); err != nil {
		return "", false, err
	}
	if number <= 0 || gitinput.ObjectFormat(head) != "sha1" {
		return "", false, errors.New("review requires a recorded draft number and head commit")
	}
	var pr pullRequestResponse
	if err := g.call(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/pulls/%d", a.Repository, number), "", http.StatusOK, nil, &pr); err != nil {
		return "", false, err
	}
	return pr.Base.SHA, pr.matchesDraft(a, head, number), nil
}
