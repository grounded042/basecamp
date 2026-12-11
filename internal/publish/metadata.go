package publish

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"unicode"
)

// DraftSummaryInstructions asks for review metadata in the existing final
// response. Any additional engineering details can follow the six lines.
const DraftSummaryInstructions = `

Start your final response with these labeled lines for the draft pull request:
PR title: concise description of the change (80 bytes at most)
Changes: what changed
Rationale: why the change was needed
Testing: checks actually run and their results, or say none were run
Limitations: what remains unverified or out of scope
Security: security implications, or say none were identified

Use one short line of plain prose per field. Spell out test commands and their
scope in prose. Omit Markdown, URLs, paths, issue references, mentions, and
sensitive details from these lines. Put any additional engineering details
after a blank line.`

const (
	draftMetadataSuffix = ".pr.json"
	maxDraftTitle       = 80
	maxDraftField       = 320
	maxDraftMetadata    = 2 << 10
)

type draftMetadata struct {
	Title       string `json:"title,omitempty"`
	Changes     string `json:"changes,omitempty"`
	Rationale   string `json:"rationale,omitempty"`
	Testing     string `json:"testing,omitempty"`
	Limitations string `json:"limitations,omitempty"`
	Security    string `json:"security,omitempty"`
}

// An unreadable advisory field must not invalidate the surrounding intent.
func (m *draftMetadata) UnmarshalJSON(data []byte) error {
	type fields draftMetadata
	var decoded fields
	*m = draftMetadata{}
	if json.Unmarshal(data, &decoded) == nil {
		*m = draftMetadata(decoded).sanitized()
	}
	return nil
}

// StageDraftMetadata hands advisory text to the pinned publisher alongside
// the patch in the parent's private temporary directory. No agent text goes
// into the subprocess arguments, environment, or execution evidence.
func StageDraftMetadata(patchFile, summary string) error {
	var m draftMetadata
	lines := strings.SplitN(strings.TrimLeft(summary, " \t\n"), "\n", 7)
	for _, field := range []struct {
		label string
		dest  *string
	}{
		{"PR title:", &m.Title}, {"Changes:", &m.Changes}, {"Rationale:", &m.Rationale},
		{"Testing:", &m.Testing}, {"Limitations:", &m.Limitations}, {"Security:", &m.Security},
	} {
		if len(lines) > 0 {
			if text, ok := strings.CutPrefix(lines[0], field.label); ok {
				*field.dest = text
				lines = lines[1:]
			}
		}
	}
	m = m.sanitized()
	if m == (draftMetadata{}) {
		return nil
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(patchFile+draftMetadataSuffix, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func readDraftMetadata(patchFile string) draftMetadata {
	var m draftMetadata
	data, err := readRegular(patchFile+draftMetadataSuffix, maxDraftMetadata, true)
	if err != nil || json.Unmarshal(data, &m) != nil {
		return draftMetadata{}
	}
	return m
}

func (m draftMetadata) sanitized() draftMetadata {
	return draftMetadata{
		Title:       safeDraftText(m.Title, maxDraftTitle),
		Changes:     safeDraftText(m.Changes, maxDraftField),
		Rationale:   safeDraftText(m.Rationale, maxDraftField),
		Testing:     safeDraftText(m.Testing, maxDraftField),
		Limitations: safeDraftText(m.Limitations, maxDraftField),
		Security:    safeDraftText(m.Security, maxDraftField),
	}
}

var githubTextReference = regexp.MustCompile(`(?i)(\bgh-[0-9]+\b|\b[0-9a-f]{7,40}\b)`)

// Use a small plain-text alphabet, rather than guessing which Markdown, HTML,
// URL, issue, mention, or quick-action syntax GitHub will interpret. Periods
// can end words but cannot join hostnames or addresses. Reject a whole field
// when it violates the format so removing syntax cannot reverse its meaning.
func safeDraftText(text string, limit int) string {
	text = strings.Trim(text, " ")
	if len(text) > limit || githubTextReference.MatchString(text) {
		return ""
	}
	var period bool
	for _, r := range text {
		if r == ' ' {
			period = false
			continue
		}
		if period || !(unicode.IsLetter(r) || unicode.IsNumber(r) || strings.ContainsRune(".,;()-'’", r)) {
			return ""
		}
		period = r == '.'
	}
	if !strings.ContainsFunc(text, unicode.IsLetter) {
		return ""
	}
	return strings.Join(strings.Fields(text), " ")
}

func (m draftMetadata) render(a TaskAssignment) (title, body string) {
	m = m.sanitized()
	title = m.Title
	if title == "" {
		title = "Basecamp job " + a.TaskID
	}
	body = "### Agent-reported summary\n\n"
	if m.Changes == "" && m.Rationale == "" && m.Testing == "" && m.Limitations == "" && m.Security == "" {
		body += "No publishable agent summary was available.\n"
	} else {
		body += "- **Changes:** " + draftValue(m.Changes) +
			"\n- **Rationale:** " + draftValue(m.Rationale) +
			"\n- **Testing:** " + draftValue(m.Testing) +
			"\n- **Limitations:** " + draftValue(m.Limitations) +
			"\n- **Security:** " + draftValue(m.Security) + "\n"
	}
	body += "\n### Basecamp publishing evidence\n\n" +
		"- Job ID: `" + a.TaskID + "`\n" +
		"- Starting commit: `" + a.StartCommit + "`\n" +
		"- Basecamp validated the patch against the recorded parent and verified the commit tree, ancestry, and task branch on GitHub.\n" +
		"- Publishing checks do not run project tests or independently verify agent reports.\n"
	return title, body
}

func draftValue(value string) string {
	if value == "" {
		return "No publishable report."
	}
	return value
}
