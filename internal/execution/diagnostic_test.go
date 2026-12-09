package execution

import (
	"io"
	"strings"
	"testing"
)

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
