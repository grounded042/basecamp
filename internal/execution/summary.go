package execution

import (
	"context"
	"strings"
)

type agentSummaryKey struct{}

// WithAgentSummary adds a sink for the agent's final response, separate
// from the observers of trusted execution evidence and live progress.
func WithAgentSummary(ctx context.Context, report func(string)) context.Context {
	if previous, ok := ctx.Value(agentSummaryKey{}).(func(string)); ok {
		return context.WithValue(ctx, agentSummaryKey{}, func(text string) {
			previous(text)
			report(text)
		})
	}
	return context.WithValue(ctx, agentSummaryKey{}, report)
}

// ReportAgentSummary accepts only complete, user-visible text from the
// adapter. It can report after cancellation while the adapter drains the turn.
func ReportAgentSummary(ctx context.Context, text string, secrets ...string) {
	if ctx == nil {
		return
	}
	report, _ := ctx.Value(agentSummaryKey{}).(func(string))
	if report == nil {
		return
	}
	text = RedactAgentText(ctx, text, secrets...)
	if strings.TrimSpace(text) != "" {
		report(text)
	}
}

// RedactAgentText preserves multiline prose while removing credentials and
// unsafe terminal controls.
func RedactAgentText(ctx context.Context, text string, secrets ...string) string {
	secrets = diagnosticSecrets(ctx, secrets)
	text = redact(text, secrets)
	// Preserve paragraphs but normalize alternate line separators. Check
	// again for credentials joined by removing terminal or format controls.
	text = strings.NewReplacer("\u2028", "\n", "\u2029", "\n").Replace(text)
	return redact(text, secrets)
}
