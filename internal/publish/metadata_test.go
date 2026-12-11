package publish

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAdvisoryDraftFieldsRejectActiveText(t *testing.T) {
	for _, text := range []string{
		"Resolve GH-123",
		"Resolve owner/repo#123",
		"Review commit 1a2b3c4",
		"Visit www.example.invalid",
		"Open <https://example.invalid>",
		"Notify &#64;owner",
		"Notify @org/team",
		"Add <img src=x>",
		"Hidden\u202e text",
		"Line\u2028break",
		"Next\n/merge",
		strings.Repeat("x", maxDraftTitle+1),
	} {
		if got := safeDraftText(text, maxDraftTitle); got != "" {
			t.Errorf("unsafe or oversized title %q was accepted as %q", text, got)
		}
	}
}

func TestUnreadableDraftMetadataDoesNotInvalidateIntent(t *testing.T) {
	for _, value := range []string{"null", `{"title":42}`, `{"title":"@owner"}`} {
		var intent PublishIntent
		record := `{"phase":"draft_pr","draft_metadata":` + value + `}`
		if err := json.Unmarshal([]byte(record), &intent); err != nil {
			t.Fatal(err)
		}
		if intent.Phase != IntentDraftPR || intent.Draft != (draftMetadata{}) {
			t.Fatalf("unexpected intent: %+v", intent)
		}
	}
}
