//go:build siwcsynthetic

package siwc

import (
	"net/http"
	"net/url"
	"os"
	"time"
)

// syntheticClientFromEnv is compiled ONLY under the explicit siwcsynthetic build
// tag for dedicated-account synthetic verification (zero production impact).
// It rewrites requests targeting https://auth.openai.com and https://api.openai.com
// to a local loopback http://127.0.0.1:<port> synthetic provider while keeping
// authorize URLs on https://auth.openai.com.
func syntheticClientFromEnv() *Client {
	raw := os.Getenv("BASECAMP_SIWC_SYNTHETIC_ENDPOINT")
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil
	}
	base := newProtocolHTTPClient(30 * time.Second)
	baseTransport := base.Transport
	base.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		if cloned.URL.Scheme == "https" && (cloned.URL.Host == "auth.openai.com" || cloned.URL.Host == "api.openai.com") {
			cloned.URL.Scheme = "http"
			cloned.URL.Host = u.Host
			cloned.Host = u.Host
		}
		return baseTransport.RoundTrip(cloned)
	})
	return &Client{
		issuer:        DefaultIssuer,
		resource:      DefaultResource,
		httpClient:    base,
		revokeBackoff: 10 * time.Millisecond,
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
