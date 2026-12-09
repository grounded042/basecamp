package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxReviewCriteria = 4096
const MaxFindingsBytes = 8192

type ReviewRequest struct {
	OriginalJob    string `json:"original_job"`
	Criteria       string `json:"criteria"`
	OriginalStatus string `json:"original_status"`
}

type PRReview struct {
	PullRequest  int64     `json:"pull_request"`
	StartCommit  string    `json:"start_commit"`
	BaseCommit   string    `json:"base_commit"`
	HeadCommit   string    `json:"head_commit"`
	TargetBranch string    `json:"target_branch"`
	Findings     []Finding `json:"findings"`
	// Freshness is populated on explicit inspection, never persisted as current.
	Freshness string `json:"freshness,omitempty"`
}

type Finding struct {
	Severity    string `json:"severity"`
	Side        string `json:"side"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Explanation string `json:"explanation"`
	Correction  string `json:"correction"`
}

func ParseFindings(data []byte) ([]Finding, error) {
	invalid := errors.New("reviewer did not return valid bounded findings JSON")
	if len(data) > MaxFindingsBytes || !utf8.Valid(data) {
		return nil, invalid
	}
	var response struct {
		Findings []Finding `json:"findings"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&response) != nil || d.Decode(new(any)) != io.EOF || response.Findings == nil || len(response.Findings) > 20 {
		return nil, invalid
	}
	ranks := []string{"critical", "high", "medium", "low", "info"}
	safe := func(s string, limit int) bool {
		return len(s) <= limit && strings.TrimSpace(s) != "" && !strings.ContainsRune(s, utf8.RuneError) && strings.IndexFunc(s, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
		}) < 0
	}
	for _, f := range response.Findings {
		if !slices.Contains(ranks, f.Severity) || (f.Side != "base" && f.Side != "head" && f.Side != "start") ||
			!fs.ValidPath(f.File) || f.File == "." || strings.Contains(f.File, `\`) || !safe(f.File, 512) ||
			f.Line < 1 || !safe(f.Explanation, 1024) || !safe(f.Correction, 1024) {
			return nil, invalid
		}
	}
	slices.SortStableFunc(response.Findings, func(a, b Finding) int {
		return slices.Index(ranks, a.Severity) - slices.Index(ranks, b.Severity)
	})
	return response.Findings, nil
}
