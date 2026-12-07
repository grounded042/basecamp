package siwc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	DefaultIssuer   = "https://auth.openai.com"
	DefaultResource = "https://api.openai.com/v1"
	DefaultModel    = "gpt-6.2-sol"
	DefaultAppName  = "basecamp"
	CallbackPath    = "/auth/callback"
	CompletePath    = "/auth/complete"
	DynamicClientID = "dynamic_agent_client"
	RequestedScopes = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"

	StatusConnected                      = "connected"
	StatusAccessCheckInProgress          = "access_check_in_progress"
	StatusRefreshInProgress              = "refresh_in_progress"
	StatusReplacementPendingVerification = "replacement_pending_verification"
	StatusRevocationInProgress           = "revocation_in_progress"
	StatusReauthRequired                 = "reauth_required"

	minimumAccessLifetime = 4 * time.Minute // proactive renewal threshold for durable SIWC sessions
	clockTolerance        = 5 * time.Second
	maxProtocolBody       = 256 << 10
	maxModelCatalogBody   = 4 << 20
	defaultRevokeBackoff  = 300 * time.Millisecond
	cleanupRevokeTimeout  = 20 * time.Second
	completeGraceTimeout  = 500 * time.Millisecond
	jwksCooldown          = 30 * time.Second
	maxPendingFutureSkew  = 5 * time.Minute
)

var (
	requiredScopes    = []string{"chatgpt.tokens.use.direct", "resource.invoke"}
	safeIDPattern     = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.:[\]-]*$`)
	modelSlugPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,199}$`)
	callbackClientPat = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,200}$`)
	providerReqIDPat  = regexp.MustCompile(`^req_[a-zA-Z0-9_-]{1,96}$`)
	errBodyTooLarge   = errors.New("response body exceeded bounded limit")

	permanentRefreshCodes = map[string]bool{
		"invalid_grant":             true,
		"invalid_refresh_token":     true,
		"token_expired":             true,
		"refresh_token_expired":     true,
		"refresh_token_invalidated": true,
		"refresh_token_reused":      true,
	}
)

var (
	ErrIdentityVerificationUnavailable = errors.New("OpenAI identity verification is temporarily unavailable")
	ErrInvalidIDToken                  = errors.New("OpenAI ID token failed verification")
	ErrAccountMismatch                 = errors.New("OpenAI sign-in returned a different account than the saved registration")
	ErrInvalidTokenResponse            = errors.New("OpenAI returned an invalid token response")
	ErrRegistrationIncomplete          = errors.New("OpenAI did not complete app registration")
	ErrCredentialRejected              = errors.New("OpenAI rejected the subscription credential")
	ErrRevocationFailed                = errors.New("OpenAI did not confirm session revocation")
	ErrRevocationConfirmed             = errors.New("OpenAI confirmed remote revocation of rejected credentials")
	ErrRevocationUnconfirmed           = errors.New("remote revocation of rejected credentials could not be confirmed; disconnect Basecamp in ChatGPT Settings")
)

// ProtocolError carries safe, bounded classification metadata without secrets
// or raw response bodies.
type ProtocolError struct {
	Code              string
	Reason            string
	Status            int
	ResponseBytes     int64
	HasResponseBytes  bool
	ResponseTruncated bool
	Retryable         bool
	RequestID         string
	Message           string
	Cause             error
}

func (e *ProtocolError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Code != "" {
		return "SIWC protocol error: " + e.Code
	}
	return "SIWC protocol error"
}

func (e *ProtocolError) Unwrap() error { return e.Cause }

func isPermanentRefreshError(err error) bool {
	var pe *ProtocolError
	return errors.As(err, &pe) && permanentRefreshCodes[pe.Code]
}

func isIdentityOrTokenFailure(err error) bool {
	return errors.Is(err, ErrAccountMismatch) ||
		errors.Is(err, ErrInvalidIDToken) ||
		errors.Is(err, ErrInvalidTokenResponse)
}

func isAccessCredentialRejection(err error) bool {
	if errors.Is(err, ErrCredentialRejected) {
		return true
	}
	var pe *ProtocolError
	if !errors.As(err, &pe) {
		return false
	}
	if pe.Status == http.StatusUnauthorized {
		return true
	}
	switch pe.Code {
	case "invalid_token", "invalid_api_key", "subscription_sharing_invalid_user":
		return true
	}
	return false
}

// DiscoveryDocument holds verified OpenID Connect metadata for the SIWC issuer.
type DiscoveryDocument struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	RevocationEndpoint    string `json:"revocation_endpoint,omitempty"`
}

// RegistrationRecord identifies the Mac's single Basecamp dynamic registration.
type RegistrationRecord struct {
	HostID   string `json:"hostId"`
	ClientID string `json:"clientId"`
	Subject  string `json:"subject,omitempty"`
}

// SessionIdentity holds optional non-authoritative display claims from an ID token.
type SessionIdentity struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}

// StoredCredentials holds renewable OAuth credentials for the active session.
type StoredCredentials struct {
	AccessToken       string          `json:"accessToken"`
	RefreshToken      string          `json:"refreshToken,omitempty"`
	ExpiresAt         int64           `json:"expiresAt"`
	EarliestRefreshAt json.RawMessage `json:"earliestRefreshAt,omitempty"`
}

// PendingRefresh records an unverified refresh replacement durably before
// subsequent verification and promotion so restarts or JWKS outages never
// re-send a consumed refresh token.
type PendingRefresh struct {
	Credentials StoredCredentials `json:"credentials"`
	Scopes      []string          `json:"scopes"`
	IDToken     string            `json:"idToken,omitempty"`
	ReceivedAt  int64             `json:"receivedAt"`
}

// SessionRecord is the persisted JSON payload inside session.json across the
// explicit durable states: connected, access_check_in_progress,
// refresh_in_progress, replacement_pending_verification,
// revocation_in_progress, and reauth_required.
type SessionRecord struct {
	Version              int                `json:"version,omitempty"`
	ClientID             string             `json:"clientId,omitempty"`
	Subject              string             `json:"subject,omitempty"`
	Status               string             `json:"status"`
	Scopes               []string           `json:"scopes,omitempty"`
	SavedAt              string             `json:"savedAt,omitempty"`
	RefreshStartedAt     string             `json:"refreshStartedAt,omitempty"`
	RevocationStartedAt  string             `json:"revocationStartedAt,omitempty"`
	Identity             *SessionIdentity   `json:"identity,omitempty"`
	ProfileIDToken       string             `json:"profileIdToken,omitempty"`
	Credentials          *StoredCredentials `json:"credentials,omitempty"`
	PendingRefresh       *PendingRefresh    `json:"pendingRefresh,omitempty"`
	RejectedAccessSHA256 string             `json:"rejectedAccessSha256,omitempty"`

	// Fields present on tokenless invalidated markers (Status == "reauth_required").
	Reason              string `json:"reason,omitempty"`
	RevocationConfirmed bool   `json:"revocation_confirmed,omitempty"`
}

// Model is a listed model returned by GET /v1/models.
type Model struct {
	Slug        string `json:"slug"`
	DisplayName string `json:"display_name"`
}

// ValidateModelSlug verifies that slug is a bounded, safe SIWC model identifier
// for outbound configuration and inference requests.
func ValidateModelSlug(slug string) error {
	if !modelSlugPattern.MatchString(slug) {
		return errors.New("invalid subscription model identifier")
	}
	return nil
}

func validCatalogString(s string) bool {
	if strings.TrimSpace(s) == "" || !utf8.ValidString(s) {
		return false
	}
	return utf16Len(s) <= 200
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

type catalogFieldState int

const (
	catalogFieldMissing catalogFieldState = iota
	catalogFieldWrongType
	catalogFieldString
)

func decodeCatalogStringField(entry map[string]json.RawMessage, key string) (string, catalogFieldState) {
	raw, ok := entry[key]
	if !ok {
		return "", catalogFieldMissing
	}
	var s *string
	if err := json.Unmarshal(raw, &s); err != nil || s == nil {
		return "", catalogFieldWrongType
	}
	return *s, catalogFieldString
}

// AuthorizeOptions configures a single OAuth 2.0 + PKCE + OIDC sign-in attempt.
type AuthorizeOptions struct {
	AppName         string
	HostID          string
	SavedClientID   string
	ExpectedSubject string
	LoginHint       string
	Reconsent       bool
	RedirectPort    int
	OpenBrowser     func(context.Context, string) error
	OnRegistration  func(clientID string) error
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// Client implements OpenAI's Sign in with ChatGPT OAuth/OIDC protocol natively in Go.
type Client struct {
	issuer        string
	resource      string
	httpClient    *http.Client
	now           func() time.Time
	revokeBackoff time.Duration

	mu          sync.Mutex
	discovery   *DiscoveryDocument
	jwksURI     string
	jwksKeys    map[string]*rsa.PublicKey
	jwksFetched time.Time
}

// NewClient constructs a hardened SIWC protocol client for production endpoints.
func NewClient() *Client {
	return &Client{
		issuer:        DefaultIssuer,
		resource:      DefaultResource,
		httpClient:    newProtocolHTTPClient(30 * time.Second),
		now:           time.Now,
		revokeBackoff: defaultRevokeBackoff,
	}
}

func newProtocolHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  20 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		DisableKeepAlives:      true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *Client) effectiveIssuer() string {
	if c != nil && c.issuer != "" {
		return c.issuer
	}
	return DefaultIssuer
}

func (c *Client) effectiveResource() string {
	if c != nil && c.resource != "" {
		return c.resource
	}
	return DefaultResource
}

func (c *Client) effectiveHTTPClient() *http.Client {
	if c != nil && c.httpClient != nil {
		return c.httpClient
	}
	return newProtocolHTTPClient(30 * time.Second)
}

func (c *Client) currentTime() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *Client) backoff() time.Duration {
	if c != nil && c.revokeBackoff > 0 {
		return c.revokeBackoff
	}
	return defaultRevokeBackoff
}

// Discover loads and validates the issuer's OpenID Connect discovery document.
func (c *Client) Discover(ctx context.Context) (DiscoveryDocument, error) {
	c.mu.Lock()
	if c.discovery != nil {
		doc := *c.discovery
		c.mu.Unlock()
		return doc, nil
	}
	c.mu.Unlock()

	issuer := c.effectiveIssuer()
	issuerOrigin, err := strictOrigin(issuer)
	if err != nil {
		return DiscoveryDocument{}, &ProtocolError{Code: "discovery_failed", Retryable: true, Message: "SIWC issuer configuration is invalid"}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return DiscoveryDocument{}, &ProtocolError{Code: "discovery_failed", Retryable: true, Message: "could not create discovery request", Cause: err}
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.doRequest(req)
	if err != nil {
		return DiscoveryDocument{}, err
	}
	defer resp.Body.Close()

	body, err := readBoundedBody(resp.Body, maxProtocolBody)
	if err != nil {
		return DiscoveryDocument{}, classifyReadError(ctx, err)
	}
	if resp.StatusCode != http.StatusOK {
		return DiscoveryDocument{}, &ProtocolError{
			Code:      "discovery_failed",
			Status:    resp.StatusCode,
			Retryable: true,
			Message:   "OpenAI sign-in configuration could not be verified",
		}
	}
	var doc DiscoveryDocument
	if err := json.Unmarshal(body, &doc); err != nil || doc.Issuer != issuer {
		return DiscoveryDocument{}, &ProtocolError{Code: "discovery_failed", Retryable: true, Message: "OpenAI sign-in configuration could not be verified"}
	}
	for _, endpoint := range []struct {
		url      string
		optional bool
	}{
		{doc.AuthorizationEndpoint, false},
		{doc.TokenEndpoint, false},
		{doc.JWKSURI, false},
		{doc.RevocationEndpoint, true},
	} {
		if endpoint.optional && endpoint.url == "" {
			continue
		}
		origin, oErr := strictOrigin(endpoint.url)
		if oErr != nil || origin != issuerOrigin {
			return DiscoveryDocument{}, &ProtocolError{Code: "discovery_failed", Retryable: true, Message: "OpenAI sign-in configuration endpoint origin mismatch"}
		}
	}

	c.mu.Lock()
	c.discovery = &doc
	c.mu.Unlock()
	return doc, nil
}

func strictOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("invalid URL origin")
	}
	return u.Scheme + "://" + u.Host, nil
}

func (c *Client) doRequest(req *http.Request) (*http.Response, error) {
	resp, err := c.effectiveHTTPClient().Do(req)
	if err != nil {
		if req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
		return nil, &ProtocolError{
			Code:      "network_error",
			Retryable: true,
			Message:   "could not reach OpenAI authentication service",
			Cause:     err,
		}
	}
	return resp, nil
}

func classifyReadError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return &ProtocolError{
		Code:      "network_error",
		Retryable: true,
		Message:   "interrupted response from OpenAI",
		Cause:     err,
	}
}

func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errBodyTooLarge
	}
	return data, nil
}

func (c *Client) invalidateJWKS(uri string) {
	c.mu.Lock()
	if c.jwksURI == uri {
		c.jwksKeys = nil
		c.jwksFetched = time.Time{}
	}
	c.mu.Unlock()
}

func (c *Client) signingKey(ctx context.Context, jwksURI, kid string) (*rsa.PublicKey, error) {
	if kid == "" {
		return nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token header missing key identifier", Cause: ErrInvalidIDToken}
	}

	c.mu.Lock()
	if c.jwksURI == jwksURI && c.jwksKeys != nil {
		if key, ok := c.jwksKeys[kid]; ok {
			c.mu.Unlock()
			return key, nil
		}
		// Refresh immediately on unknown kid unless we just fetched within cooldown.
		if c.currentTime().Sub(c.jwksFetched) < jwksCooldown {
			// Clear cached set so a transient empty/rotated set doesn't stick.
			c.jwksKeys = nil
			c.jwksFetched = time.Time{}
		}
	}
	c.mu.Unlock()

	keys, err := c.fetchJWKS(ctx, jwksURI)
	if err != nil {
		c.invalidateJWKS(jwksURI)
		return nil, err
	}
	key, ok := keys[kid]
	if !ok {
		c.invalidateJWKS(jwksURI)
		return nil, &ProtocolError{
			Code:      "identity_verification_unavailable",
			Retryable: true,
			Message:   "OpenAI signing key is temporarily unavailable",
			Cause:     ErrIdentityVerificationUnavailable,
		}
	}
	c.mu.Lock()
	c.jwksURI = jwksURI
	c.jwksKeys = keys
	c.jwksFetched = c.currentTime()
	c.mu.Unlock()
	return key, nil
}

func (c *Client) fetchJWKS(ctx context.Context, jwksURI string) (map[string]*rsa.PublicKey, error) {
	jwksCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(jwksCtx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, &ProtocolError{Code: "identity_verification_unavailable", Retryable: true, Cause: ErrIdentityVerificationUnavailable}
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.doRequest(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &ProtocolError{Code: "identity_verification_unavailable", Retryable: true, Cause: ErrIdentityVerificationUnavailable}
	}
	defer resp.Body.Close()

	body, err := readBoundedBody(resp.Body, maxProtocolBody)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &ProtocolError{Code: "identity_verification_unavailable", Retryable: true, Cause: ErrIdentityVerificationUnavailable}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &ProtocolError{Code: "identity_verification_unavailable", Status: resp.StatusCode, Retryable: true, Cause: ErrIdentityVerificationUnavailable}
	}
	var payload struct {
		Keys *[]jwkEntry `json:"keys"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Keys == nil {
		return nil, &ProtocolError{Code: "identity_verification_unavailable", Retryable: true, Cause: ErrIdentityVerificationUnavailable}
	}
	out := make(map[string]*rsa.PublicKey, len(*payload.Keys))
	duplicate := make(map[string]bool)
	for _, k := range *payload.Keys {
		if k.Kid == "" {
			continue
		}
		if _, exists := out[k.Kid]; exists || duplicate[k.Kid] {
			delete(out, k.Kid)
			duplicate[k.Kid] = true
			continue
		}
		if k.Kty != "RSA" || (k.Alg != "" && k.Alg != "RS256") || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pub, err := parseRSAPublicJWK(k.N, k.E)
		if err != nil {
			// Malformed key entry for a kid is treated as unavailable key material.
			continue
		}
		out[k.Kid] = pub
	}
	return out, nil
}

func parseRSAPublicJWK(nStr, eStr string) (*rsa.PublicKey, error) {
	if nStr == "" || eStr == "" {
		return nil, errors.New("missing RSA key parameters")
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil || len(nBytes) == 0 {
		return nil, errors.New("invalid RSA modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, errors.New("invalid RSA exponent")
	}
	modulus := new(big.Int).SetBytes(nBytes)
	exponent := new(big.Int).SetBytes(eBytes).Int64()
	if modulus.BitLen() < 2048 || exponent < 3 || exponent > math.MaxInt32 || exponent%2 == 0 {
		return nil, errors.New("invalid RSA key parameters")
	}
	return &rsa.PublicKey{N: modulus, E: int(exponent)}, nil
}

// VerifyIDToken verifies an OpenAI RS256 OIDC ID token against the issuer's JWKS
// using Go standard library crypto/rsa and crypto/sha256.
func (c *Client) VerifyIDToken(ctx context.Context, rawToken, clientID, expectedNonce string, evalTime time.Time) (string, *SessionIdentity, error) {
	if rawToken == "" || len(rawToken) > maxRecord {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "missing or oversized ID token", Cause: ErrInvalidIDToken}
	}
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "malformed ID token", Cause: ErrInvalidIDToken}
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "invalid ID token header encoding", Cause: ErrInvalidIDToken}
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "invalid ID token payload encoding", Cause: ErrInvalidIDToken}
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) == 0 {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "invalid ID token signature encoding", Cause: ErrInvalidIDToken}
	}

	var header struct {
		Alg  string   `json:"alg"`
		Kid  string   `json:"kid"`
		Crit []string `json:"crit"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Alg != "RS256" || header.Kid == "" || len(header.Crit) > 0 {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "unsupported or invalid ID token header", Cause: ErrInvalidIDToken}
	}

	doc, err := c.Discover(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return "", nil, ctx.Err()
		}
		return "", nil, &ProtocolError{Code: "identity_verification_unavailable", Retryable: true, Cause: ErrIdentityVerificationUnavailable}
	}
	pubKey, err := c.signingKey(ctx, doc.JWKSURI, header.Kid)
	if err != nil {
		return "", nil, err
	}

	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token signature verification failed", Cause: ErrInvalidIDToken}
	}

	dec := json.NewDecoder(strings.NewReader(string(payloadBytes)))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil || claims == nil {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token claims could not be decoded", Cause: ErrInvalidIDToken}
	}

	iss, _ := claims["iss"].(string)
	if iss != doc.Issuer {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token issuer mismatch", Cause: ErrInvalidIDToken}
	}
	audList, ok := parseAudienceClaim(claims["aud"])
	if !ok || !slices.Contains(audList, clientID) {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token audience mismatch", Cause: ErrInvalidIDToken}
	}
	if rawAZP, hasAZP := claims["azp"]; hasAZP {
		azp, ok := rawAZP.(string)
		if !ok || azp != clientID {
			return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token authorized party mismatch", Cause: ErrInvalidIDToken}
		}
	} else if len(audList) > 1 {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token with multiple audiences missing azp", Cause: ErrInvalidIDToken}
	}

	expSec, ok := parseNumericClaim(claims["exp"])
	if !ok {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token missing expiration claim", Cause: ErrInvalidIDToken}
	}
	iatSec, ok := parseNumericClaim(claims["iat"])
	if !ok {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token missing issued-at claim", Cause: ErrInvalidIDToken}
	}
	if evalTime.IsZero() {
		evalTime = c.currentTime()
	}
	nowUnix := float64(evalTime.UnixNano()) / 1e9
	tol := clockTolerance.Seconds()
	if nowUnix > expSec+tol {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token has expired", Cause: ErrInvalidIDToken}
	}
	if iatSec > nowUnix+tol && iatSec > expSec {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token issued-at claim is invalid", Cause: ErrInvalidIDToken}
	}
	if rawNBF, hasNBF := claims["nbf"]; hasNBF {
		nbfSec, ok := parseNumericClaim(rawNBF)
		if !ok || nowUnix+tol < nbfSec {
			return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token is not yet valid", Cause: ErrInvalidIDToken}
		}
	}

	sub, _ := claims["sub"].(string)
	if strings.TrimSpace(sub) == "" {
		return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token missing subject", Cause: ErrInvalidIDToken}
	}
	if expectedNonce != "" {
		nonce, _ := claims["nonce"].(string)
		if subtle.ConstantTimeCompare([]byte(nonce), []byte(expectedNonce)) != 1 {
			return "", nil, &ProtocolError{Code: "invalid_id_token", Message: "ID token nonce mismatch", Cause: ErrInvalidIDToken}
		}
	}

	var id *SessionIdentity
	name, hasName := claims["name"].(string)
	email, hasEmail := claims["email"].(string)
	if (hasName && name != "") || (hasEmail && email != "") {
		id = &SessionIdentity{Name: name, Email: email}
	}
	return sub, id, nil
}

func parseAudienceClaim(raw any) ([]string, bool) {
	switch v := raw.(type) {
	case string:
		if v == "" {
			return nil, false
		}
		return []string{v}, true
	case []any:
		if len(v) == 0 {
			return nil, false
		}
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok || s == "" {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func parseNumericClaim(raw any) (float64, bool) {
	switch v := raw.(type) {
	case json.Number:
		f, err := v.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return v, true
	default:
		return 0, false
	}
}

func randomBase64URL() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type callbackResult struct {
	code     string
	clientID string
	err      error
}

type callbackListener struct {
	redirectURI string
	result      <-chan callbackResult
	close       func()
}

func startCallbackListener(ctx context.Context, port int, expectedState, savedClientID string) (*callbackListener, error) {
	if port < 0 || port > 65535 {
		return nil, &ProtocolError{Code: "callback_port_unavailable", Message: "invalid loopback redirect port"}
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, &ProtocolError{Code: "callback_port_unavailable", Message: "sign-in callback port is unavailable", Cause: err}
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port < 1 || tcpAddr.Port > 65535 {
		_ = ln.Close()
		return nil, &ProtocolError{Code: "callback_port_unavailable", Message: "could not determine callback port"}
	}
	selectedPort := tcpAddr.Port
	expectedHost := fmt.Sprintf("127.0.0.1:%d", selectedPort)
	redirectURI := fmt.Sprintf("http://%s%s", expectedHost, CallbackPath)

	resCh := make(chan callbackResult, 1)
	completeDone := make(chan struct{})
	var (
		mu             sync.Mutex
		settled        bool
		resultSent     bool
		completeServed bool
	)
	sendResult := func(res callbackResult) {
		mu.Lock()
		if resultSent {
			mu.Unlock()
			return
		}
		resultSent = true
		settled = true
		mu.Unlock()
		resCh <- res
	}
	claimCallback := func() bool {
		mu.Lock()
		defer mu.Unlock()
		if settled {
			return false
		}
		settled = true
		return true
	}
	claimComplete := func() bool {
		mu.Lock()
		defer mu.Unlock()
		if !settled || completeServed {
			return false
		}
		completeServed = true
		close(completeDone)
		return true
	}

	const csp = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
	const htmlPage = `<!doctype html><html lang="en"><meta charset="utf-8"><title>Return to your app</title><style>body{font:17px system-ui;max-width:32rem;margin:18vh auto;padding:24px;color:#202123}h1{font-size:26px}</style><h1>Return to your app</h1><p>The app will finish checking your ChatGPT connection. You can close this tab.</p></html>`

	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if r.Method != http.MethodGet || r.Host != expectedHost {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "Not found")
			return
		}

		if r.URL.Path == CompletePath {
			if r.URL.RawQuery != "" || !claimComplete() {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, "Not found")
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, htmlPage)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			return
		}

		mu.Lock()
		alreadySettled := settled
		mu.Unlock()
		if r.URL.Path != CallbackPath || alreadySettled {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "Not found")
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "Invalid request")
			return
		}
		states := q["state"]
		if len(states) != 1 || subtle.ConstantTimeCompare([]byte(states[0]), []byte(expectedState)) != 1 {
			// Unrelated loopback requests must not consume the pending transaction.
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "Invalid sign-in state. Return to the browser tab that started sign-in.")
			return
		}
		if !claimCallback() {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "Not found")
			return
		}

		// Native HTTP 303 redirect to a clean, query-free completion URL removes
		// code and state from the browser location bar without any JavaScript.
		w.Header().Set("Location", CompletePath)
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusSeeOther)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}

		if errVals, hasErr := q["error"]; hasErr {
			code := ""
			if len(errVals) > 0 {
				code = errVals[0]
			}
			sendResult(callbackResult{err: parseAPIError(map[string]any{"error": code}, http.StatusBadRequest, "")})
			return
		}
		codes := q["code"]
		clientIDs := q["client_id"]
		var returnedClientID string
		hasReturnedClientID := false
		if len(clientIDs) == 1 {
			returnedClientID = clientIDs[0]
			hasReturnedClientID = true
		}
		resolvedClientID := savedClientID
		if hasReturnedClientID {
			resolvedClientID = returnedClientID
		}
		if len(codes) != 1 || codes[0] == "" || len(clientIDs) > 1 ||
			resolvedClientID == "" || !callbackClientPat.MatchString(resolvedClientID) ||
			resolvedClientID == DynamicClientID ||
			(savedClientID != "" && hasReturnedClientID && savedClientID != returnedClientID) {
			sendResult(callbackResult{err: &ProtocolError{
				Code:    "registration_incomplete",
				Message: "OpenAI did not complete app registration",
				Cause:   ErrRegistrationIncomplete,
			}})
			return
		}
		sendResult(callbackResult{code: codes[0], clientID: resolvedClientID})
	})

	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	var closeOnce sync.Once
	closeFn := func() {
		closeOnce.Do(func() {
			// If a valid callback was accepted, allow a short grace window for
			// the browser to follow the 303 redirect to /auth/complete; any
			// replay to /auth/callback is already rejected with 404.
			mu.Lock()
			waitComplete := settled && !completeServed
			mu.Unlock()
			if waitComplete {
				timer := time.NewTimer(completeGraceTimeout)
				select {
				case <-completeDone:
					timer.Stop()
				case <-timer.C:
				}
			}
			shutCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			if err := server.Shutdown(shutCtx); err != nil {
				_ = server.Close()
			}
		})
	}

	go func() {
		if serveErr := server.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			sendResult(callbackResult{err: &ProtocolError{Code: "callback_failed", Message: "local sign-in listener stopped", Cause: serveErr}})
		}
	}()

	stopCancel := context.AfterFunc(ctx, func() {
		sendResult(callbackResult{err: ctx.Err()})
		closeFn()
	})
	wrappedClose := func() {
		stopCancel()
		closeFn()
	}

	return &callbackListener{
		redirectURI: redirectURI,
		result:      resCh,
		close:       wrappedClose,
	}, nil
}

// Authorize performs the documented SIWC dynamic registration / returning
// authorization, PKCE S256 code exchange, and RS256 JWKS identity verification.
// Once the token endpoint issues credentials, Authorize retains cleanup
// responsibility (bounded remote revocation) on every failure path until it
// transfers a valid SessionRecord to the caller.
func (c *Client) Authorize(ctx context.Context, opts AuthorizeOptions) (*SessionRecord, error) {
	if opts.OpenBrowser == nil {
		return nil, errors.New("browser authorization handoff callback is required")
	}
	if !hostIDPattern.MatchString(opts.HostID) {
		return nil, errors.New("valid host UUID is required for SIWC authorization")
	}
	if opts.SavedClientID != "" && !clientIDPattern.MatchString(opts.SavedClientID) {
		return nil, errors.New("saved SIWC client ID is invalid")
	}
	appName := opts.AppName
	if appName == "" {
		appName = DefaultAppName
	}

	state, err := randomBase64URL()
	if err != nil {
		return nil, err
	}
	nonce, err := randomBase64URL()
	if err != nil {
		return nil, err
	}
	verifier, err := randomBase64URL()
	if err != nil {
		return nil, err
	}

	doc, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	listener, err := startCallbackListener(ctx, opts.RedirectPort, state, opts.SavedClientID)
	if err != nil {
		return nil, err
	}
	defer listener.close()

	clientIDParam := DynamicClientID
	if opts.SavedClientID != "" {
		clientIDParam = opts.SavedClientID
	}
	authURL, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return nil, &ProtocolError{Code: "discovery_failed", Retryable: true, Message: "invalid authorization endpoint"}
	}
	params := url.Values{
		"client_id":             {clientIDParam},
		"response_type":         {"code"},
		"redirect_uri":          {listener.redirectURI},
		"scope":                 {RequestedScopes},
		"resource":              {c.effectiveResource()},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge_method": {"S256"},
		"code_challenge":        {pkceS256(verifier)},
		"ext_agent_host_id":     {opts.HostID},
	}
	if opts.SavedClientID == "" {
		params.Set("agent_name_hint", appName)
	}
	if opts.LoginHint != "" {
		params.Set("login_hint", opts.LoginHint)
	}
	if opts.Reconsent {
		params.Set("prompt", "consent")
	}
	authURL.RawQuery = params.Encode()
	rawAuthURL := authURL.String()

	if err := validateAuthorizeURLForIssuer(rawAuthURL, c.effectiveIssuer(), clientIDParam, opts.HostID); err != nil {
		return nil, err
	}
	if err := opts.OpenBrowser(ctx, rawAuthURL); err != nil {
		return nil, fmt.Errorf("owner browser authorization handoff failed: %w", err)
	}

	var cb callbackResult
	select {
	case cb = <-listener.result:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if cb.err != nil {
		return nil, cb.err
	}
	if !clientIDPattern.MatchString(cb.clientID) {
		return nil, &ProtocolError{Code: "registration_incomplete", Message: "issued client ID failed validation", Cause: ErrRegistrationIncomplete}
	}
	if opts.OnRegistration != nil {
		if err := opts.OnRegistration(cb.clientID); err != nil {
			return nil, err
		}
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {cb.clientID},
		"code":          {cb.code},
		"code_verifier": {verifier},
		"redirect_uri":  {listener.redirectURI},
		"resource":      {c.effectiveResource()},
	}
	tokenData, err := c.tokenRequest(ctx, doc.TokenEndpoint, form)
	if err != nil {
		if errors.Is(err, ErrInvalidTokenResponse) {
			// HTTP 2xx returned an unparseable response; credentials may have
			// been issued and remote revocation cannot be confirmed.
			return nil, errors.Join(err, ErrRevocationUnconfirmed, ErrRevocationFailed)
		}
		return nil, err
	}

	// Ownership of newly issued credentials stays with Authorize until a valid
	// SessionRecord is returned. Every failure path below attempts bounded
	// remote revocation and honestly distinguishes confirmed vs unconfirmed.
	cleanupIssued := func(cause error) error {
		rt := extractRefreshToken(tokenData)
		if revErr := c.revokeIssuedRefreshToken(cb.clientID, rt); revErr == nil {
			return errors.Join(cause, ErrRevocationConfirmed)
		}
		return errors.Join(cause, ErrRevocationUnconfirmed, ErrRevocationFailed)
	}

	idToken, ok := tokenData["id_token"].(string)
	if !ok || idToken == "" {
		return nil, cleanupIssued(&ProtocolError{Code: "invalid_id_token", Message: "OpenAI did not return a verifiable ID token", Cause: ErrInvalidIDToken})
	}
	subject, identity, err := c.VerifyIDToken(ctx, idToken, cb.clientID, nonce, c.currentTime())
	if err != nil {
		return nil, cleanupIssued(err)
	}
	if opts.ExpectedSubject != "" && subject != opts.ExpectedSubject {
		return nil, cleanupIssued(&ProtocolError{Code: "account_mismatch", Message: "sign-in returned a different ChatGPT account", Cause: ErrAccountMismatch})
	}
	if err := ctx.Err(); err != nil {
		return nil, cleanupIssued(err)
	}

	scopes, creds, err := c.parseTokenFields(tokenData, nil, false)
	if err != nil {
		return nil, cleanupIssued(err)
	}
	return &SessionRecord{
		Version:        1,
		ClientID:       cb.clientID,
		Subject:        subject,
		Status:         StatusConnected,
		Scopes:         scopes,
		SavedAt:        c.currentTime().UTC().Format(time.RFC3339Nano),
		Identity:       identity,
		ProfileIDToken: idToken,
		Credentials:    creds,
	}, nil
}

// PrepareRefresh validates refresh preconditions and resolves OIDC discovery
// before any durable refresh intent is recorded or any refresh token is sent.
func (c *Client) PrepareRefresh(ctx context.Context, prev *SessionRecord) (DiscoveryDocument, error) {
	if prev == nil || prev.ClientID == "" || prev.Subject == "" {
		return DiscoveryDocument{}, &ProtocolError{Code: "invalid_grant", Message: "stored session is incomplete", Cause: ErrSessionInvalid}
	}
	if prev.Credentials == nil || prev.Credentials.RefreshToken == "" {
		return DiscoveryDocument{}, &ProtocolError{Code: "invalid_grant", Message: "stored session has no refresh token"}
	}
	nowMs := c.currentTime().UnixMilli()
	if eligibleMs, hasEarliest := parseEarliestRefreshMs(prev.Credentials.EarliestRefreshAt); hasEarliest && eligibleMs > nowMs {
		return DiscoveryDocument{}, ErrRenewalNotReady
	}
	doc, err := c.Discover(ctx)
	if err != nil {
		return DiscoveryDocument{}, err
	}
	if err := ctx.Err(); err != nil {
		return DiscoveryDocument{}, err
	}
	return doc, nil
}

// ExchangeRefresh dispatches the refresh_token request (after refresh intent
// has been durably persisted) and returns a PendingRefresh checkpoint for every
// successful response, including valid responses without an ID token.
func (c *Client) ExchangeRefresh(ctx context.Context, doc DiscoveryDocument, prev *SessionRecord) (*PendingRefresh, error) {
	if prev == nil || prev.ClientID == "" || prev.Credentials == nil || prev.Credentials.RefreshToken == "" {
		return nil, &ProtocolError{Code: "invalid_grant", Message: "stored session has no refresh token"}
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {prev.ClientID},
		"refresh_token": {prev.Credentials.RefreshToken},
		"resource":      {c.effectiveResource()},
	}
	tokenData, err := c.tokenRequest(ctx, doc.TokenEndpoint, form)
	if err != nil {
		return nil, err
	}

	cleanupIssued := func(cause error) error {
		rt := extractRefreshToken(tokenData)
		if revErr := c.revokeIssuedRefreshToken(prev.ClientID, rt); revErr == nil {
			return errors.Join(cause, ErrRevocationConfirmed)
		}
		return errors.Join(cause, ErrRevocationUnconfirmed, ErrRevocationFailed)
	}

	scopes, creds, err := c.parseTokenFields(tokenData, prev.Scopes, true)
	if err != nil {
		return nil, cleanupIssued(err)
	}
	var idToken string
	if rawIDToken, exists := tokenData["id_token"]; exists {
		s, ok := rawIDToken.(string)
		if !ok || s == "" {
			return nil, cleanupIssued(&ProtocolError{Code: "invalid_id_token", Message: "OpenAI returned an invalid refreshed ID token", Cause: ErrInvalidIDToken})
		}
		idToken = s
	}
	return &PendingRefresh{
		Credentials: *creds,
		Scopes:      append([]string(nil), scopes...),
		IDToken:     idToken,
		ReceivedAt:  c.currentTime().UnixMilli(),
	}, nil
}

// VerifyPendingRefresh validates a durably checkpointed replacement and builds
// the promoted connected SessionRecord. If an ID token was returned with the
// refresh response, it verifies the signature, claims, and subject binding at
// PendingRefresh.ReceivedAt without weakening identity verification.
func (c *Client) VerifyPendingRefresh(ctx context.Context, rec *SessionRecord) (*SessionRecord, error) {
	if rec == nil || rec.ClientID == "" || rec.Subject == "" {
		return nil, &ProtocolError{Code: "invalid_token_response", Message: "stored session is incomplete", Cause: ErrInvalidTokenResponse}
	}
	now := c.currentTime()
	if err := validatePendingRefresh(rec.PendingRefresh, now.UnixMilli()); err != nil {
		return nil, err
	}
	for _, scope := range requiredScopes {
		if !slices.Contains(rec.PendingRefresh.Scopes, scope) {
			return nil, &ProtocolError{Code: "invalid_token_response", Message: "refreshed session is missing required scopes", Cause: ErrInvalidTokenResponse}
		}
	}

	credCopy := rec.PendingRefresh.Credentials
	next := &SessionRecord{
		Version:              1,
		ClientID:             rec.ClientID,
		Subject:              rec.Subject,
		Status:               StatusConnected,
		Scopes:               append([]string(nil), rec.PendingRefresh.Scopes...),
		SavedAt:              now.UTC().Format(time.RFC3339Nano),
		Identity:             rec.Identity,
		ProfileIDToken:       rec.ProfileIDToken,
		Credentials:          &credCopy,
		RejectedAccessSHA256: rec.RejectedAccessSHA256,
	}
	if rec.PendingRefresh.IDToken != "" {
		subject, identity, err := c.VerifyIDToken(ctx, rec.PendingRefresh.IDToken, rec.ClientID, "", time.UnixMilli(rec.PendingRefresh.ReceivedAt))
		if err != nil {
			return nil, err
		}
		if subject != rec.Subject {
			return nil, &ProtocolError{Code: "account_mismatch", Message: "refreshed OpenAI identity does not match saved registration", Cause: ErrAccountMismatch}
		}
		next.Subject = subject
		if identity != nil {
			next.Identity = identity
		}
		next.ProfileIDToken = rec.PendingRefresh.IDToken
	}
	return next, nil
}

func validatePendingRefresh(p *PendingRefresh, nowMs int64) error {
	if p == nil || p.Credentials.RefreshToken == "" || p.Credentials.AccessToken == "" {
		return &ProtocolError{Code: "invalid_token_response", Message: "pending refresh checkpoint is incomplete", Cause: ErrInvalidTokenResponse}
	}
	if p.ReceivedAt <= 0 || p.ReceivedAt > nowMs+maxPendingFutureSkew.Milliseconds() {
		return &ProtocolError{Code: "invalid_token_response", Message: "pending refresh receipt timestamp is invalid", Cause: ErrInvalidTokenResponse}
	}
	return nil
}

func extractRefreshToken(tokenData map[string]any) string {
	if tokenData == nil {
		return ""
	}
	rt, _ := tokenData["refresh_token"].(string)
	return rt
}

func (c *Client) tokenRequest(ctx context.Context, endpoint string, form url.Values) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := readBoundedBody(resp.Body, maxProtocolBody)
	if err != nil {
		return nil, classifyReadError(ctx, err)
	}
	var parsed any
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	decodeErr := dec.Decode(&parsed)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if decodeErr != nil {
			parsed = nil
		}
		return nil, parseAPIError(parsed, resp.StatusCode, resp.Header.Get("X-Request-Id"))
	}
	obj, ok := parsed.(map[string]any)
	if decodeErr != nil || !ok {
		return nil, &ProtocolError{Code: "invalid_token_response", Status: resp.StatusCode, Message: "OpenAI returned an invalid token response", Cause: ErrInvalidTokenResponse}
	}
	return obj, nil
}

func (c *Client) parseTokenFields(data map[string]any, inheritedScopes []string, requireRefresh bool) ([]string, *StoredCredentials, error) {
	var scopes []string
	if rawScope, hasScope := data["scope"]; hasScope && rawScope != nil {
		scopeStr, ok := rawScope.(string)
		if !ok {
			return nil, nil, &ProtocolError{Code: "invalid_token_response", Message: "invalid scope field in token response", Cause: ErrInvalidTokenResponse}
		}
		scopes = strings.Fields(scopeStr)
	} else if len(inheritedScopes) > 0 {
		scopes = append([]string(nil), inheritedScopes...)
	} else {
		return nil, nil, &ProtocolError{Code: "invalid_token_response", Message: "token response missing granted scopes", Cause: ErrInvalidTokenResponse}
	}

	accessToken, _ := data["access_token"].(string)
	refreshToken, _ := data["refresh_token"].(string)
	if accessToken == "" {
		if requireRefresh || slices.Contains(scopes, "offline_access") || slices.Contains(scopes, "chatgpt.tokens.use.direct") {
			return nil, nil, &ProtocolError{Code: "invalid_token_response", Message: "token response missing access token", Cause: ErrInvalidTokenResponse}
		}
		return scopes, nil, nil
	}
	tokenType, _ := data["token_type"].(string)
	expiresIn, okExp := parseNumericClaim(data["expires_in"])
	if !strings.EqualFold(tokenType, "bearer") || !okExp || expiresIn <= 0 || expiresIn > 365*24*3600 {
		return nil, nil, &ProtocolError{Code: "invalid_token_response", Message: "token response returned incomplete credentials", Cause: ErrInvalidTokenResponse}
	}
	if (requireRefresh || slices.Contains(scopes, "offline_access")) && refreshToken == "" {
		return nil, nil, &ProtocolError{Code: "invalid_token_response", Message: "token response missing refresh token", Cause: ErrInvalidTokenResponse}
	}

	creds := &StoredCredentials{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresAt:    c.currentTime().UnixMilli() + int64(expiresIn*1000),
	}
	if rawEarliest, ok := data["earliest_refresh_at"]; ok && rawEarliest != nil {
		switch v := rawEarliest.(type) {
		case string, json.Number, float64:
			if encoded, err := json.Marshal(v); err == nil {
				creds.EarliestRefreshAt = encoded
			}
		}
	}
	return scopes, creds, nil
}

func parseEarliestRefreshMs(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var num json.Number
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return 0, false
	}
	switch v := val.(type) {
	case json.Number:
		num = v
		f, err := num.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return int64(f * 1000), true
	case string:
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if ts, err := time.Parse(layout, v); err == nil {
				return ts.UnixMilli(), true
			}
		}
		return 0, false
	default:
		return 0, false
	}
}

// ListModels fetches the signed-in account's visible model catalog from GET /v1/models.
func (c *Client) ListModels(ctx context.Context, accessToken string) ([]Model, error) {
	if accessToken == "" {
		return nil, &ProtocolError{Code: "invalid_token", Status: http.StatusUnauthorized, Cause: ErrCredentialRejected}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.effectiveResource()+"/models", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := c.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	reqID := safeIdentifier(resp.Header.Get("X-Request-Id"), 160)
	body, err := readBoundedBody(resp.Body, maxModelCatalogBody)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return nil, parseAPIError(nil, resp.StatusCode, resp.Header.Get("X-Request-Id"))
			}
			respBytes := int64(maxModelCatalogBody)
			truncated := true
			if resp.ContentLength > maxModelCatalogBody {
				respBytes = resp.ContentLength
				truncated = false
			}
			return nil, &ProtocolError{
				Code:              "invalid_model_catalog",
				Reason:            ModelCatalogReasonOversizedResponse,
				Status:            resp.StatusCode,
				ResponseBytes:     respBytes,
				HasResponseBytes:  true,
				ResponseTruncated: truncated,
				Retryable:         true,
				RequestID:         reqID,
				Message:           "OpenAI returned an oversized model catalog",
			}
		}
		return nil, classifyReadError(ctx, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var parsed any
		if json.Unmarshal(body, &parsed) != nil {
			parsed = nil
		}
		return nil, parseAPIError(parsed, resp.StatusCode, resp.Header.Get("X-Request-Id"))
	}

	respBytes := int64(len(body))
	malformed := func(reason, msg string) error {
		return &ProtocolError{
			Code:             "invalid_model_catalog",
			Reason:           reason,
			Status:           resp.StatusCode,
			ResponseBytes:    respBytes,
			HasResponseBytes: true,
			Retryable:        true,
			RequestID:        reqID,
			Message:          msg,
		}
	}

	if !json.Valid(body) {
		return nil, malformed(ModelCatalogReasonInvalidJSON, "OpenAI returned invalid JSON in the model catalog")
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return nil, malformed(ModelCatalogReasonMissingModelsArray, "OpenAI returned a model catalog without a models array")
	}
	rawModels, hasModels := root["models"]
	var rawEntries []json.RawMessage
	if !hasModels || json.Unmarshal(rawModels, &rawEntries) != nil || rawEntries == nil {
		return nil, malformed(ModelCatalogReasonMissingModelsArray, "OpenAI returned a model catalog without a models array")
	}

	out := make([]Model, 0, len(rawEntries))
	for _, rawEntry := range rawEntries {
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(rawEntry, &entry); err != nil || entry == nil {
			continue
		}
		visibility, visState := decodeCatalogStringField(entry, "visibility")
		if visState != catalogFieldString || visibility != "list" {
			continue
		}
		slug, slugState := decodeCatalogStringField(entry, "slug")
		if slugState == catalogFieldWrongType {
			return nil, malformed(ModelCatalogReasonInvalidFieldType, "OpenAI returned a listed model with a non-string slug")
		}
		if slugState == catalogFieldMissing || !validCatalogString(slug) {
			return nil, malformed(ModelCatalogReasonInvalidSlug, "OpenAI returned a listed model with an invalid slug")
		}
		displayName, nameState := decodeCatalogStringField(entry, "display_name")
		if nameState == catalogFieldWrongType {
			return nil, malformed(ModelCatalogReasonInvalidFieldType, "OpenAI returned a listed model with a non-string display name")
		}
		if nameState == catalogFieldMissing || !validCatalogString(displayName) {
			return nil, malformed(ModelCatalogReasonInvalidDisplayName, "OpenAI returned a listed model with an invalid display name")
		}
		out = append(out, Model{Slug: slug, DisplayName: displayName})
	}
	return out, nil
}

// Revoke revokes the session's active (or pending rotated) refresh token using
// the discovered OAuth 2.0 revocation endpoint. HTTP 200 confirms revocation.
func (c *Client) Revoke(ctx context.Context, rec *SessionRecord) error {
	if rec == nil || (rec.Credentials == nil && rec.PendingRefresh == nil) {
		return &ProtocolError{Code: "revocation_failed", Retryable: true, Message: "remote revocation could not be confirmed", Cause: ErrRevocationFailed}
	}
	token := ""
	if rec.PendingRefresh != nil && rec.PendingRefresh.Credentials.RefreshToken != "" {
		token = rec.PendingRefresh.Credentials.RefreshToken
	} else if rec.Credentials != nil {
		token = rec.Credentials.RefreshToken
	}
	return c.revokeRefreshToken(ctx, rec.ClientID, token)
}

func (c *Client) revokeIssuedRefreshToken(clientID, token string) error {
	revokeCtx, cancel := context.WithTimeout(context.Background(), cleanupRevokeTimeout)
	defer cancel()
	return c.revokeRefreshToken(revokeCtx, clientID, token)
}

func (c *Client) revokeRefreshToken(ctx context.Context, clientID, token string) error {
	if token == "" || clientID == "" {
		return &ProtocolError{Code: "revocation_failed", Retryable: true, Message: "remote revocation could not be confirmed", Cause: ErrRevocationFailed}
	}
	doc, err := c.Discover(ctx)
	if err != nil || doc.RevocationEndpoint == "" {
		return &ProtocolError{Code: "revocation_failed", Retryable: true, Message: "remote revocation endpoint could not be verified", Cause: ErrRevocationFailed}
	}

	form := url.Values{
		"token":           {token},
		"token_type_hint": {"refresh_token"},
		"client_id":       {clientID},
	}
	encodedForm := form.Encode()

	for attempt := 0; attempt < 2; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		req, reqErr := http.NewRequestWithContext(attemptCtx, http.MethodPost, doc.RevocationEndpoint, strings.NewReader(encodedForm))
		if reqErr != nil {
			cancel()
			break
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, doErr := c.doRequest(req)
		retryable := false
		if doErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
			_ = resp.Body.Close()
			cancel()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			retryable = resp.StatusCode >= 500
		} else {
			cancel()
			var pe *ProtocolError
			retryable = errors.As(doErr, &pe) && pe.Code == "network_error"
		}
		if !retryable || attempt == 1 {
			break
		}
		timer := time.NewTimer(c.backoff())
		select {
		case <-ctx.Done():
			timer.Stop()
			return &ProtocolError{Code: "revocation_failed", Retryable: true, Message: "remote revocation was interrupted", Cause: ErrRevocationFailed}
		case <-timer.C:
		}
	}
	return &ProtocolError{Code: "revocation_failed", Retryable: true, Message: "remote revocation could not be confirmed", Cause: ErrRevocationFailed}
}

func parseAPIError(body any, status int, requestID string) error {
	detail, _ := body.(map[string]any)
	for depth := 0; depth < 4 && detail != nil; depth++ {
		if nested, ok := detail["error"].(map[string]any); ok {
			detail = nested
		} else if nested, ok := detail["detail"].(map[string]any); ok {
			detail = nested
		} else {
			break
		}
	}
	code := "api_error"
	if detail != nil {
		if s, ok := detail["error"].(string); ok && safeIdentifier(s, 100) != "" {
			code = s
		} else if s, ok := detail["code"].(string); ok && safeIdentifier(s, 100) != "" {
			code = s
		}
	}
	safeReqID := safeIdentifier(requestID, 160)
	retryable := status == http.StatusTooManyRequests || status >= 500
	switch code {
	case "subscription_sharing_usage_unavailable", "subscription_sharing_user_unavailable", "subscription_sharing_v2_user_unavailable":
		retryable = true
	}
	var cause error
	if status == http.StatusUnauthorized || code == "invalid_token" || code == "invalid_api_key" || code == "subscription_sharing_invalid_user" {
		cause = ErrCredentialRejected
	}
	return &ProtocolError{
		Code:      code,
		Status:    status,
		Retryable: retryable,
		RequestID: safeReqID,
		Message:   "OpenAI rejected the SIWC protocol request",
		Cause:     cause,
	}
}

func safeIdentifier(value string, maxLen int) string {
	if value == "" || len(value) > maxLen || !safeIDPattern.MatchString(value) {
		return ""
	}
	return value
}

func validateAuthorizeURLForIssuer(raw, expectedIssuer, expectedClientID, expectedHostID string) error {
	if len(raw) == 0 || len(raw) > 4096 {
		return errors.New("invalid SIWC authorization URL")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return errors.New("invalid SIWC authorization URL")
		}
	}
	wantOrigin, err := strictOrigin(expectedIssuer)
	if err != nil {
		return errors.New("invalid SIWC issuer")
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" {
		return errors.New("invalid SIWC authorization URL")
	}
	gotOrigin, err := strictOrigin(u.Scheme + "://" + u.Host)
	if err != nil || gotOrigin != wantOrigin {
		return errors.New("SIWC authorization URL origin does not match issuer")
	}
	q := u.Query()
	if q.Get("id_token_hint") != "" {
		return errors.New("SIWC authorization URL must not embed saved ID tokens")
	}
	if q.Get("response_type") != "code" ||
		q.Get("client_id") != expectedClientID ||
		q.Get("ext_agent_host_id") != expectedHostID ||
		q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" ||
		q.Get("state") == "" ||
		q.Get("nonce") == "" {
		return errors.New("SIWC authorization URL failed OAuth parameter validation")
	}
	redir, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redir.Scheme != "http" || redir.Hostname() != "127.0.0.1" ||
		redir.Path != CallbackPath || redir.RawQuery != "" || redir.Fragment != "" || redir.User != nil {
		return errors.New("SIWC authorization URL must use a loopback /auth/callback redirect")
	}
	port, err := strconv.Atoi(redir.Port())
	if err != nil || port < 1 || port > 65535 {
		return errors.New("SIWC authorization URL redirect port is invalid")
	}
	return nil
}

func hasRequiredScopes(scopes []string) bool {
	for _, scope := range requiredScopes {
		if !slices.Contains(scopes, scope) {
			return false
		}
	}
	return true
}

func usableConnectedSession(rec *SessionRecord, reg RegistrationRecord) bool {
	if rec == nil || rec.ClientID != reg.ClientID || rec.Subject != reg.Subject || rec.Status != StatusConnected || rec.PendingRefresh != nil {
		return false
	}
	if !hasRequiredScopes(rec.Scopes) {
		return false
	}
	return rec.Credentials != nil && rec.Credentials.RefreshToken != ""
}

func usableAccessCheckSession(rec *SessionRecord, reg RegistrationRecord) bool {
	if rec == nil || rec.ClientID != reg.ClientID || rec.Subject != reg.Subject || rec.Status != StatusAccessCheckInProgress || rec.PendingRefresh != nil {
		return false
	}
	if !hasRequiredScopes(rec.Scopes) {
		return false
	}
	return rec.Credentials != nil && rec.Credentials.RefreshToken != "" &&
		rec.Credentials.AccessToken == "" && rec.Credentials.ExpiresAt == 0 &&
		rec.RejectedAccessSHA256 != ""
}
