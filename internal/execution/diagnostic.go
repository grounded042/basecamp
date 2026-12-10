package execution

import (
	"context"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

type diagnosticKey struct{}
type diagnosticSecretsKey struct{}

// WithDiagnostics keeps free-form operational details separate from evidence
// used for admission, accounting and publication.
func WithDiagnostics(ctx context.Context, progress, detail func(string)) context.Context {
	return context.WithValue(ctx, diagnosticKey{}, [2]func(string){progress, detail})
}

func Progress(ctx context.Context, message string) {
	if ctx == nil {
		return
	}
	if sinks, ok := ctx.Value(diagnosticKey{}).([2]func(string)); ok && sinks[0] != nil {
		sinks[0](message)
	}
}

// ProgressText reports untrusted user-visible text through the progress sink.
// Use complete messages so credentials can be redacted before any text is shown.
// The source label must be supplied by the caller, never by the agent.
func ProgressText(ctx context.Context, source, message string, secrets ...string) {
	if ctx == nil {
		return
	}
	secrets = diagnosticSecrets(ctx, secrets)
	message = strings.Join(strings.Fields(redact(message, secrets)), " ")
	// Removing controls and folding whitespace can expose a credential that
	// didn't match the original text.
	message = redact(message, secrets)
	if message == "" {
		return
	}
	// Progress also appears in the bounded job status snapshot.
	const maxText = 1024
	if len(message) > maxText {
		cut := maxText - len("…")
		for !utf8.RuneStart(message[cut]) {
			cut--
		}
		message = message[:cut] + "…"
	}
	Progress(ctx, source+": "+message)
}

func Detail(ctx context.Context, source, message string, secrets ...string) {
	if ctx == nil {
		return
	}
	if sinks, ok := ctx.Value(diagnosticKey{}).([2]func(string)); ok && sinks[1] != nil && message != "" {
		sinks[1](source + ": " + redact(message, diagnosticSecrets(ctx, secrets)))
	}
}

func WithDiagnosticSecrets(ctx context.Context, secrets ...string) context.Context {
	return context.WithValue(ctx, diagnosticSecretsKey{}, secrets)
}

func diagnosticSecrets(ctx context.Context, secrets []string) []string {
	if inherited, ok := ctx.Value(diagnosticSecretsKey{}).([]string); ok {
		return append(append([]string(nil), secrets...), inherited...)
	}
	return secrets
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
	return message
}

// DiagnosticWriter drains complete diagnostic streams through the existing
// redaction sink. Chunk sizes govern working memory, not retention.
func DiagnosticWriter(ctx context.Context, source string, secrets ...string) io.WriteCloser {
	secrets = diagnosticSecrets(ctx, secrets)
	d := &diagnosticWriter{ctx: ctx, source: source, secrets: secrets, overlap: 256}
	for _, secret := range secrets {
		d.overlap = max(d.overlap, len(secret))
	}
	return d
}

type diagnosticWriter struct {
	ctx                  context.Context
	source, pending      string
	secrets              []string
	overlap              int
	skipLine, privateKey bool
}

func (d *diagnosticWriter) Write(data []byte) (int, error) {
	const block = 32 << 10
	written := len(data)
	for len(data) > 0 {
		n := min(len(data), block)
		d.pending += string(data[:n])
		data = data[n:]
		d.flush(false)
	}
	return written, nil
}

func (d *diagnosticWriter) Close() error {
	d.flush(true)
	return nil
}

func (d *diagnosticWriter) flush(last bool) {
	const pemEnd = "PRIVATE KEY-----"
	if d.privateKey {
		end := strings.Index(d.pending, "-----END ")
		if end >= 0 {
			endSuffix := strings.Index(d.pending[end:], pemEnd)
			if endSuffix >= 0 {
				d.pending = d.pending[end+endSuffix+len(pemEnd):]
				d.privateKey = false
			}
		}
		if d.privateKey {
			d.pending = d.pending[max(0, len(d.pending)-d.overlap):]
			return
		}
	}
	if d.skipLine {
		newline := strings.IndexByte(d.pending, '\n')
		if newline < 0 {
			d.pending = ""
			return
		}
		d.pending = d.pending[newline+1:]
		d.skipLine = false
	}

	cut := len(d.pending)
	if !last {
		if newline := strings.LastIndexByte(d.pending, '\n'); newline >= 0 {
			cut = newline + 1
		} else if cut < 2*d.overlap+32<<10 {
			return
		} else {
			cut -= d.overlap
			for cut > 0 && !utf8.RuneStart(d.pending[cut]) {
				cut--
			}
		}
	}
	for _, secret := range d.secrets {
		if secret == "" {
			continue
		}
		start := max(0, cut-len(secret))
		if found := strings.Index(d.pending[start:], secret); found >= 0 && start+found < cut {
			cut = max(cut, start+found+len(secret))
		}
	}
	for _, span := range credentialText.FindAllStringIndex(d.pending, -1) {
		if span[0] >= cut {
			break
		}
		cut = max(cut, span[1])
		if !last && span[1] == len(d.pending) {
			match := d.pending[span[0]:span[1]]
			d.privateKey = strings.HasPrefix(match, "-----BEGIN ") && !strings.Contains(match, "-----END ")
			d.skipLine = !d.privateKey && !strings.HasSuffix(match, "\n")
		}
	}
	if cut > 0 {
		Detail(d.ctx, d.source, d.pending[:cut], d.secrets...)
		d.pending = d.pending[cut:]
	}
}
