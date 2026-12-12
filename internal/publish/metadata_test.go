package publish

import (
	"strings"
	"testing"
)

const realisticPRBody = "Cancel the stale read in `internal/control/api.go` before starting another one. " +
	"The previous behavior was introduced in `848e00b615abdee2245caf7f6db705774a71a287`.\n\n" +
	"### What changed\n\n" +
	"- Keep `reconcile / vérifier` in the same transaction; preserve `HTTP 409` handling.\n" +
	"- See [the API docs](https://docs.example.test/api?q=release&format=json) and owner/repo#37.\n\n" +
	"> Review note: the `state.json` migration still needs a live replay.\n\n" +
	"```sh\nCGO_ENABLED=1 go test -race ./... && go vet ./...\ngit show HEAD@{1} -- 'internal/control/api.go'\n```\n"

func TestDraftMetadataPreservesMarkdown(t *testing.T) {
	const title = "Retry / réessayer: handle HTTP 409 in `job inspect` (Linux & macOS)"
	// A long report still fits both the serialized record and GitHub's body.
	body := realisticPRBody + strings.Repeat("Additional test output from the replay.\n", 1200)
	rec := TaskRecord{PendingIntent: &PublishIntent{}}
	parsedTitle, report := splitAgentSummary("PR title: " + title + "\n\n" + body)
	setDraftMetadata(&rec, parsedTitle, report)
	if got := rec.PendingIntent.Metadata; got.Title != title || got.Body != body {
		t.Fatalf("generated title or Markdown changed; title = %q, body bytes = %d, want %d", got.Title, len(got.Body), len(body))
	}
}

func TestDraftMetadataNeutralizesActionsInPlace(t *testing.T) {
	const body = "Ask @maintainer and (@org/team), or email eng@example.test.\n" +
		"Escalate to &#64;release-team if needed.\n\n" +
		"Closes: #27, fixes owner/repo#28 and RESOLVES https://github.com/owner/repo/issues/29.\n\n" +
		"![Trace](https://example.test/trace.png) and ![snapshot][capture].\n" +
		"[capture]: https://example.test/snapshot.png\n\n" +
		`<PICTURE><source srcset="https://example.test/light.png"><img src='https://example.test/dark.png'></PICTURE>` +
		"\n\n" + realisticPRBody
	const want = "Ask @\u200bmaintainer and (@\u200borg/team), or email eng@example.test.\n" +
		"Escalate to @\u200brelease-team if needed.\n\n" +
		"C\u200bloses: #27, f\u200bixes owner/repo#28 and R\u200bESOLVES https://github.com/owner/repo/issues/29.\n\n" +
		"[Trace](https://example.test/trace.png) and [snapshot][capture].\n" +
		"[capture]: https://example.test/snapshot.png\n\n" +
		`&lt;PICTURE>&lt;source srcset="https://example.test/light.png">&lt;img src='https://example.test/dark.png'></PICTURE>` +
		"\n\n" + realisticPRBody
	rec := TaskRecord{PendingIntent: &PublishIntent{}}
	title, report := splitAgentSummary("PR title: Explain @maintainer's report\n\n" + body)
	setDraftMetadata(&rec, title, report)
	got := rec.PendingIntent.Metadata
	if got.Title != "Explain @\u200bmaintainer's report" || got.Body != want {
		t.Fatalf("unexpected title or Markdown: %q\n%s", got.Title, got.Body)
	}
}

func TestDraftMetadataFallsBackAtRealLimits(t *testing.T) {
	a := TaskAssignment{TaskID: "test", StartCommit: strings.Repeat("a", 40)}
	const title = "Keep a usable title"
	const defaultTitle = "Basecamp job test"
	defaultBody := "Patch validated against `" + a.StartCommit + "`. Review the changes before merging."
	for _, tc := range []struct {
		name, summary, title, body string
	}{
		{"missing", "", defaultTitle, defaultBody},
		{"report without title", realisticPRBody, defaultTitle, defaultBody + "\n\n---\n\n**Agent report (reported by Codex)**\n\n" + realisticPRBody},
		{"GitHub title limit", "PR title: " + strings.Repeat("é", 257), defaultTitle, defaultBody},
		{"record envelope", "PR title: " + title + "\n\n" + strings.Repeat("表", 30000), title, defaultBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := TaskRecord{Assignment: a, PendingIntent: &PublishIntent{}}
			title, body := splitAgentSummary(tc.summary)
			setDraftMetadata(&rec, title, body)
			if got := rec.PendingIntent.Metadata; got.title(a) != tc.title || got.body(a) != tc.body {
				t.Fatalf("unexpected fallback: title = %q, body bytes = %d", got.title(a), len(got.body(a)))
			}
		})
	}
}

func TestCommitSubjectUsesSafeEngineeringTitleOrFallback(t *testing.T) {
	a := TaskAssignment{TaskID: "test"}
	const fallback = "chore(basecamp): publish approved job test"
	const title = "Fix `refs/heads` updates: réessayer on HTTP 409 (CI skip handling)"
	for _, tc := range []struct {
		name, summary, want string
	}{
		{"engineering language", "PR title: " + title + "\n\n[skip ci]", title},
		{"missing report", "", fallback},
		{"missing title", "Describe the fix\nPR title: Later in the report", fallback},
		{"empty title", "PR title: \t\n\nDescribe the fix", fallback},
		{"overlong title", "PR title: " + strings.Repeat("é", githubTitleChars+1), fallback},
		{"skip ci", "PR title: Fix 409 [skip ci]", fallback},
		{"ci skip", "PR title: Fix 409 [CI Skip]", fallback},
		{"no ci", "PR title: Fix 409 [no ci]", fallback},
		{"skip actions", "PR title: Fix 409 [skip actions]", fallback},
		{"actions skip", "PR title: Fix 409 [actions skip]", fallback},
		{"skip checks trailer", "PR title: Fix 409; skip-checks:true", fallback},
		{"skip checks trailer with whitespace", "PR title: Skip-Checks:\tTRUE", fallback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			title, _ := splitAgentSummary(tc.summary)
			if got := commitSubject(a, title); got != tc.want {
				t.Fatalf("commit subject = %q, want %q", got, tc.want)
			}
		})
	}
}
