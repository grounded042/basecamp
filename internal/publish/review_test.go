package publish

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestAnonymousDraftRevisionBinding(t *testing.T) {
	head, base, start := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	a, err := NewTaskAssignment("review-fixture", "owner/repo", 7, "main", start)
	if err != nil {
		t.Fatal(err)
	}
	valid := fmt.Sprintf(`{"number":12,"state":"open","draft":true,"head":{"ref":%q,"sha":%q,"repo":{"id":7,"full_name":"owner/repo"}},"base":{"ref":"main","sha":%q,"repo":{"id":7,"full_name":"owner/repo"}}}`, a.PublishBranch, head, base)
	for _, tc := range []struct {
		name, body string
		match      bool
	}{
		{"exact", valid, true},
		{"changed head", strings.Replace(valid, head, start, 1), false},
		{"fork", strings.Replace(valid, `"id":7`, `"id":8`, 1), false},
		{"retargeted", strings.Replace(valid, `"main"`, `"other"`, 1), false},
		{"closed", strings.Replace(valid, `"open"`, `"closed"`, 1), false},
		{"other number", strings.Replace(valid, `"number":12`, `"number":13`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newGitHubAPI()
			calls := 0
			api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/repos/owner/repo/pulls/12" || req.Header.Get("Authorization") != "" {
					t.Fatal("review lookup used unexpected API or credentials")
				}
				return jsonReply(200, tc.body), nil
			})
			got, match, err := api.draftRevision(t.Context(), a, 12, head)
			if err != nil || got != base || match != tc.match || calls != 1 {
				t.Fatalf("base %q, match %v, err %v, calls %d", got, match, err, calls)
			}
		})
	}
}
