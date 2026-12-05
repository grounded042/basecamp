//go:build publishsynthetic

package publish

import (
	"net/http"
	"net/url"
	"os"
)

// syntheticTransportFromEnv is compiled ONLY under the explicit publishsynthetic
// build tag for dedicated-account synthetic verification (zero production impact).
// It rewrites requests targeting https://api.github.com to a local loopback
// http://127.0.0.1:<port> synthetic GitHub API server.
func syntheticTransportFromEnv(base http.RoundTripper) http.RoundTripper {
	raw := os.Getenv("BASECAMP_GITHUB_SYNTHETIC_ENDPOINT")
	if raw == "" {
		return base
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return base
	}
	return syntheticRoundTripper(func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		if cloned.URL.Scheme == "https" && cloned.URL.Host == "api.github.com" {
			cloned.URL.Scheme = "http"
			cloned.URL.Host = u.Host
			cloned.Host = u.Host
		}
		return base.RoundTrip(cloned)
	})
}

type syntheticRoundTripper func(*http.Request) (*http.Response, error)

func (f syntheticRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
