package publish

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// draftMetadata supplies only human-readable text for creating the draft.
// Empty fields use the deterministic publisher defaults.
type draftMetadata struct {
	Title string `json:"title,omitempty"`
	Body  string `json:"body,omitempty"`
}

func (m draftMetadata) title(a TaskAssignment) string {
	if m.Title != "" {
		return m.Title
	}
	return "Basecamp job " + a.TaskID
}

func (m draftMetadata) body(a TaskAssignment) string {
	evidence := "Patch validated against `" + a.StartCommit + "`. Review the changes before merging."
	if m.Body == "" {
		return evidence
	}
	return evidence + "\n\n---\n\n**Agent report (reported by Codex)**\n\n" + m.Body
}

// GitHub's PR title limit. The body is bounded by the existing 64 KiB
// serialized intent (including its evidence), which also keeps the complete
// submitted body within GitHub's 65,536 character limit.
const githubTitleChars = 256

// splitAgentSummary consumes only the first line as a title. The rest of the
// report is draft prose and can never become part of a commit message.
func splitAgentSummary(summary string) (title, body string) {
	first, rest, _ := strings.Cut(summary, "\n")
	if title, hasTitle := strings.CutPrefix(first, "PR title: "); hasTitle {
		body := strings.TrimPrefix(rest, "\n")
		title = neutralizeMentions(strings.TrimSpace(title))
		if utf8.RuneCountInString(title) <= githubTitleChars {
			return title, body
		}
		return "", body
	}
	return "", summary
}

// GitHub Actions accepts bracketed skip directives in commit messages as well
// as a skip-checks trailer. Reject these forms even when written inline.
var ciSkipDirective = regexp.MustCompile(`(?i)\[(?:skip[ \t]+ci|ci[ \t]+skip|no[ \t]+ci|skip[ \t]+actions|actions[ \t]+skip)\]|\bskip-checks[ \t]*:[ \t]*true\b`)

func commitSubject(a TaskAssignment, title string) string {
	if title == "" || ciSkipDirective.MatchString(title) {
		return "chore(basecamp): publish approved job " + a.TaskID
	}
	return title
}

func setDraftMetadata(rec *TaskRecord, title, body string) {
	intent := rec.PendingIntent
	intent.Metadata.Title = title
	if strings.TrimSpace(body) != "" {
		intent.Metadata.Body = neutralizeDraftActions(body)
	}
	// Size the same confirmed record as the publishing path. Descriptive
	// text must never crowd out required publishing evidence.
	if _, err := marshalTaskRecord(rec.withConfirmedRef()); err != nil {
		intent.Metadata.Body = ""
		if _, err := marshalTaskRecord(rec.withConfirmedRef()); err != nil {
			intent.Metadata.Title = ""
		}
	}
}

var (
	mention = regexp.MustCompile(`(?i)(^|[^a-z0-9_+./@-])(?:@|&#0*64;|&#x0*40;|&commat;)([a-z0-9])`)
	closure = regexp.MustCompile(`(?i)\b(?:close[sd]?|fix(?:es|ed)?|resolve[sd]?)(?::?[[:space:]]+)(?:(?:[a-z0-9_.-]+/[a-z0-9_.-]+)?#[0-9]+|https://github\.com/[a-z0-9_.-]+/[a-z0-9_.-]+/issues/[0-9]+)`)
	media   = regexp.MustCompile(`(?i)<(?:img|picture|source|video|audio|track)\b`)
)

func neutralizeMentions(text string) string {
	// Break the mention token while keeping the reference legible, including
	// in titles where Markdown escaping is not rendered.
	return mention.ReplaceAllString(text, "${1}@\u200b${2}")
}

func neutralizeDraftActions(body string) string {
	body = neutralizeMentions(body)
	body = closure.ReplaceAllStringFunc(body, func(match string) string {
		// Leave the issue reference available as an ordinary GitHub link.
		return match[:1] + "\u200b" + match[1:]
	})
	// Use links for Markdown images, including reference images. Show raw
	// HTML media tags as text instead of loading their resources.
	body = strings.ReplaceAll(body, "![", "[")
	return media.ReplaceAllStringFunc(body, func(tag string) string {
		return "&lt;" + tag[1:]
	})
}
