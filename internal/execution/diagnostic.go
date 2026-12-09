package execution

import (
	"context"
	"regexp"
	"strings"
	"unicode"
)

type diagnosticKey struct{}
type diagnosticSecretsKey struct{}

// WithDiagnostics keeps free-form operational details separate from evidence
// used for admission, accounting and publication.
func WithDiagnostics(ctx context.Context, progress, detail func(string)) context.Context {
	return context.WithValue(ctx, diagnosticKey{}, [2]func(string){progress, detail})
}

func Progress(ctx context.Context, message string) {
	if sinks, ok := ctx.Value(diagnosticKey{}).([2]func(string)); ok && sinks[0] != nil {
		sinks[0](message)
	}
}

func Detail(ctx context.Context, source, message string, secrets ...string) {
	if sinks, ok := ctx.Value(diagnosticKey{}).([2]func(string)); ok && sinks[1] != nil && message != "" {
		if inherited, ok := ctx.Value(diagnosticSecretsKey{}).([]string); ok {
			secrets = append(secrets, inherited...)
		}
		sinks[1](source + ": " + redact(message, secrets))
	}
}

func WithDiagnosticSecrets(ctx context.Context, secrets ...string) context.Context {
	return context.WithValue(ctx, diagnosticSecretsKey{}, secrets)
}

var credentialText = regexp.MustCompile(`(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)|\bbearer[ \t]+[a-z0-9._+/=-]+|\b(?:gh[pousr]_|github_pat_|sk-)[a-z0-9_-]+|\beyJ[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]+|\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|password)\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)`)

func redact(message string, secrets []string) string {
	for _, secret := range secrets {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[redacted]")
		}
	}
	message = credentialText.ReplaceAllString(message, "[redacted]")
	message = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, message)
	return strings.TrimSpace(message)
}

// Stderr retains the end of a subprocess's diagnostic output while continuing
// to drain its pipe. Report it after Wait, outside the subprocess's sandbox.
type Stderr struct {
	data []byte
}

func (s *Stderr) Write(p []byte) (int, error) {
	const retained = 16 << 10
	if len(p) >= retained {
		// Omit the partial first line, which may include a truncated secret.
		s.data = append(s.data[:0], p[len(p)-retained:]...)
		if _, rest, ok := strings.Cut(string(s.data), "\n"); ok {
			s.data = append(s.data[:0], rest...)
		} else {
			s.data = s.data[:0]
		}
	} else {
		s.data = append(s.data, p...)
		if len(s.data) > retained {
			if _, rest, ok := strings.Cut(string(s.data[len(s.data)-retained:]), "\n"); ok {
				s.data = append(s.data[:0], rest...)
			} else {
				s.data = s.data[:0]
			}
		}
	}
	return len(p), nil
}

func (s *Stderr) String() string { return string(s.data) }
