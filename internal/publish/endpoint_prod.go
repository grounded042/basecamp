//go:build !publishsynthetic

package publish

import "net/http"

func syntheticTransportFromEnv(base http.RoundTripper) http.RoundTripper {
	return base
}
