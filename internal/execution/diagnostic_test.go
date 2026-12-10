package execution

import (
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestProgressTextRedactsBeforeTruncating(t *testing.T) {
	var got string
	ctx := WithDiagnostics(t.Context(), func(message string) { got = message }, nil)
	ProgressText(ctx, "Codex plan", "Inspect\u2028routing.\nBea\u200brer fake-auth-token "+strings.Repeat("界", 324)+" explicit-fixture credential "+strings.Repeat("界", 100), "explicit-fixture credential")
	const prefix = "Codex plan: Inspect routing. [redacted] "
	if !strings.HasPrefix(got, prefix) || !strings.HasSuffix(got, "…") || !utf8.ValidString(got) ||
		len(strings.TrimPrefix(got, "Codex plan: ")) > 1024 || strings.Count(got, "[redacted]") != 2 {
		t.Fatalf("unexpected sanitized progress (%d bytes): %q", len(got), got)
	}
}

func TestDiagnosticWriterRetainsLongOutputAndRedactsAcrossWrites(t *testing.T) {
	var saved strings.Builder
	ctx := WithDiagnostics(t.Context(), nil, func(s string) { saved.WriteString(s) })
	const secret = "disposable-executor-capability"
	log := DiagnosticWriter(ctx, "terminal", secret)
	parts := []string{
		"begin\n", strings.Repeat("x", 120<<10), "disposable-executor-", "capability",
		"\nAuthorization: Bear", "er ", strings.Repeat("a", 66<<10), "\nend\n",
	}
	for _, part := range parts {
		if _, err := io.WriteString(log, part); err != nil {
			t.Fatal(err)
		}
	}
	log.Close()
	data := saved.String()
	if strings.Count(data, "x") != 120<<10 || !strings.Contains(data, "begin") || !strings.Contains(data, "end") {
		t.Fatal("legitimate output was shortened")
	}
	if strings.Contains(data, secret) || strings.Contains(data, strings.Repeat("a", 32)) {
		t.Fatal("a credential crossed a diagnostic frame")
	}
}
