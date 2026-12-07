package siwc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func evalTempServiceDir(t *testing.T) string {
	t.Helper()
	raw := t.TempDir()
	real, err := filepath.EvalSymlinks(raw)
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	service := filepath.Join(real, "service")
	if err := os.Mkdir(service, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(service, -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(service, 0o700); err != nil {
		t.Fatal(err)
	}
	return service
}

type syntheticProvider struct {
	t      *testing.T
	server *httptest.Server
	key    *rsa.PrivateKey
	badKey *rsa.PrivateKey

	mu                    sync.Mutex
	hostID                string
	clientID              string
	subject               string
	expectedChallenge     string
	expectedNonce         string
	expectedRedirect      string
	authCode              string
	activeRefresh         map[string]bool
	refreshCount          int
	modelsCount           int
	jwksCalls             int
	revokeAttempts        int
	revokedTokens         []string
	seenAccessTokens      []string
	jwksMode              string // "", "503", "malformed", "empty", "missing-kid", "malformed-key", "rotated"
	modelsMode            string // "", "401", "500", "lost-response", "empty", "missing-model"
	refreshMode           string // "", "invalid_grant", "refresh_token_reused", "wrong-sub", "wrong-sig", "wrong-iss", "wrong-aud", "expired-id", "no-id-token", "future-earliest-num", "future-earliest-str", "reuse-access"
	authMode              string // "", "wrong-sub", "wrong-nonce", "missing-scope", "missing-id-token", "wrong-iss", "wrong-aud", "multi-aud-no-azp", "multi-aud-ok-azp", "multi-aud-bad-azp", "alg-none", "nbf-future", "expired-id", "bad-sig"
	revokeMode            string // "", "400", "500-once", "500-always", "202", "204", "lost-response"
	discoveryMode         string // "", "bad-origin", "redirect", "500"
	revoke500Attempts     int
	reissuedAccessToken   string
	customRefreshExpiresS int64
	customIDExpOffsetS    int64
	onJWKS                func()
	modelsHandler         func(http.ResponseWriter, *http.Request)
}

func newSyntheticProvider(t *testing.T, clientID, subject string) *syntheticProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	badKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sp := &syntheticProvider{
		t:             t,
		key:           key,
		badKey:        badKey,
		hostID:        "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c",
		clientID:      clientID,
		subject:       subject,
		authCode:      "synthetic-auth-code",
		activeRefresh: make(map[string]bool),
	}
	sp.server = httptest.NewServer(http.HandlerFunc(sp.serveHTTP))
	t.Cleanup(sp.server.Close)
	return sp
}

func (sp *syntheticProvider) newClient(now func() time.Time) *Client {
	targetURL, _ := url.Parse(sp.server.URL)
	base := newProtocolHTTPClient(15 * time.Second)
	baseTransport := base.Transport
	base.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		if cloned.URL.Scheme == "https" && (cloned.URL.Host == "auth.openai.com" || cloned.URL.Host == "api.openai.com") {
			cloned.URL.Scheme = "http"
			cloned.URL.Host = targetURL.Host
			cloned.Host = targetURL.Host
		}
		return baseTransport.RoundTrip(cloned)
	})
	return &Client{
		issuer:        DefaultIssuer,
		resource:      DefaultResource,
		httpClient:    base,
		now:           now,
		revokeBackoff: 5 * time.Millisecond,
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func signTestJWT(t *testing.T, key *rsa.PrivateKey, alg, kid string, claims map[string]any) string {
	t.Helper()
	hdrObj := map[string]any{"alg": alg}
	if kid != "" {
		hdrObj["kid"] = kid
	}
	hdrBytes, _ := json.Marshal(hdrObj)
	payloadBytes, _ := json.Marshal(claims)
	body := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	if alg == "none" {
		return body + ".eA"
	}
	sum := sha256.Sum256([]byte(body))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return body + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (sp *syntheticProvider) serveHTTP(w http.ResponseWriter, r *http.Request) {
	sp.mu.Lock()
	defer sp.mu.Unlock()

	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		switch sp.discoveryMode {
		case "redirect":
			w.Header().Set("Location", "https://evil.example/openid")
			w.WriteHeader(http.StatusFound)
			return
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			return
		case "bad-origin":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 DefaultIssuer,
				"authorization_endpoint": "https://evil.example/api/accounts/authorize",
				"token_endpoint":         DefaultIssuer + "/api/accounts/oauth/token",
				"jwks_uri":               DefaultIssuer + "/.well-known/jwks.json",
				"revocation_endpoint":    DefaultIssuer + "/api/accounts/oauth/revoke",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 DefaultIssuer,
			"authorization_endpoint": DefaultIssuer + "/api/accounts/authorize",
			"token_endpoint":         DefaultIssuer + "/api/accounts/oauth/token",
			"jwks_uri":               DefaultIssuer + "/.well-known/jwks.json",
			"revocation_endpoint":    DefaultIssuer + "/api/accounts/oauth/revoke",
		})
	case "/.well-known/jwks.json":
		sp.jwksCalls++
		cb := sp.onJWKS
		if cb != nil {
			sp.mu.Unlock()
			cb()
			sp.mu.Lock()
		}
		switch sp.jwksMode {
		case "503":
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		case "malformed":
			_, _ = io.WriteString(w, "{not-json")
			return
		case "empty":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}})
			return
		case "missing-kid":
			eBytes := big.NewInt(int64(sp.key.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "alg": "RS256", "kid": "other-kid", "use": "sig",
					"n": base64.RawURLEncoding.EncodeToString(sp.key.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
			return
		case "malformed-key":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "alg": "RS256", "kid": "fixture-rot", "use": "sig",
				}},
			})
			return
		}
		eBytes := big.NewInt(int64(sp.key.PublicKey.E)).Bytes()
		keys := []map[string]any{{
			"kty": "RSA", "alg": "RS256", "kid": "fixture-init", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(sp.key.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(eBytes),
		}}
		if sp.jwksMode == "rotated" || sp.jwksMode == "" {
			keys = append(keys, map[string]any{
				"kty": "RSA", "alg": "RS256", "kid": "fixture-rot", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(sp.key.PublicKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(eBytes),
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})

	case "/api/accounts/oauth/token":
		if err := r.ParseForm(); err != nil {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		if r.Form.Get("resource") != DefaultResource {
			http.Error(w, `{"error":"invalid_target"}`, http.StatusBadRequest)
			return
		}
		now := time.Now().Unix()
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if r.Form.Get("client_id") != sp.clientID ||
				r.Form.Get("code") != sp.authCode ||
				r.Form.Get("redirect_uri") != sp.expectedRedirect ||
				base64.RawURLEncoding.EncodeToString(sum[:]) != sp.expectedChallenge {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			claims := map[string]any{
				"iss":   DefaultIssuer,
				"aud":   sp.clientID,
				"sub":   sp.subject,
				"iat":   now,
				"exp":   now + 3600,
				"nonce": sp.expectedNonce,
				"email": "owner@example.invalid",
			}
			signKey := sp.key
			alg := "RS256"
			switch sp.authMode {
			case "wrong-sub":
				claims["sub"] = "wrong-account"
			case "wrong-nonce":
				claims["nonce"] = "wrong-nonce"
			case "wrong-iss":
				claims["iss"] = "https://evil.example"
			case "wrong-aud":
				claims["aud"] = "oaiapp_other"
			case "multi-aud-no-azp":
				claims["aud"] = []string{sp.clientID, "oaiapp_extra"}
			case "multi-aud-ok-azp":
				claims["aud"] = []string{sp.clientID, "oaiapp_extra"}
				claims["azp"] = sp.clientID
			case "multi-aud-bad-azp":
				claims["aud"] = []string{sp.clientID, "oaiapp_extra"}
				claims["azp"] = "oaiapp_extra"
			case "alg-none":
				alg = "none"
			case "nbf-future":
				claims["nbf"] = now + 600
			case "expired-id":
				claims["exp"] = now - 60
			case "bad-sig":
				signKey = sp.badKey
			}
			if sp.authMode == "invalid-json-200" {
				_, _ = io.WriteString(w, "{not-valid-json")
				return
			}
			rt := fmt.Sprintf("secret-refresh-init-%d", len(sp.revokedTokens)+1)
			sp.activeRefresh[rt] = true
			scope := "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
			if sp.authMode == "missing-scope" {
				scope = "openid profile email offline_access resource.invoke"
			}
			resp := map[string]any{
				"access_token":  "secret-access-init",
				"refresh_token": rt,
				"token_type":    "Bearer",
				"expires_in":    3600,
				"scope":         scope,
			}
			switch sp.authMode {
			case "missing-access-token":
				delete(resp, "access_token")
			case "bad-token-type":
				resp["token_type"] = "MAC"
			case "bad-expires-in":
				resp["expires_in"] = -10
			case "missing-refresh-token":
				delete(resp, "refresh_token")
				delete(sp.activeRefresh, rt)
			}
			if sp.authMode != "missing-id-token" {
				resp["id_token"] = signTestJWT(sp.t, signKey, alg, "fixture-init", claims)
			}
			_ = json.NewEncoder(w).Encode(resp)

		case "refresh_token":
			if sp.refreshMode == "invalid_grant" || sp.refreshMode == "refresh_token_reused" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": sp.refreshMode})
				return
			}
			sent := r.Form.Get("refresh_token")
			if r.Form.Get("client_id") != sp.clientID || !sp.activeRefresh[sent] {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "refresh_token_reused"})
				return
			}
			delete(sp.activeRefresh, sent)
			sp.refreshCount++
			nextRT := fmt.Sprintf("secret-refresh-rot-%d", sp.refreshCount)
			nextAT := fmt.Sprintf("secret-access-rot-%d", sp.refreshCount)
			if sp.refreshMode == "reuse-access" && sp.reissuedAccessToken != "" {
				nextAT = sp.reissuedAccessToken
			}
			sp.activeRefresh[nextRT] = true
			if sp.refreshMode == "lost-response" {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, hErr := hj.Hijack(); hErr == nil {
						_ = conn.Close()
						return
					}
				}
				return
			}
			expOffset := int64(3600)
			if sp.customIDExpOffsetS != 0 {
				expOffset = sp.customIDExpOffsetS
			}
			claims := map[string]any{
				"iss": DefaultIssuer,
				"aud": sp.clientID,
				"sub": sp.subject,
				"iat": now,
				"exp": now + expOffset,
			}
			signKey := sp.key
			switch sp.refreshMode {
			case "wrong-sub":
				claims["sub"] = "different-account"
			case "wrong-sig":
				signKey = sp.badKey
			case "wrong-iss":
				claims["iss"] = "https://evil.example"
			case "wrong-aud":
				claims["aud"] = "oaiapp_other"
			case "expired-id":
				claims["exp"] = now - 60
			}
			expiresIn := int64(3600)
			if sp.customRefreshExpiresS != 0 {
				expiresIn = sp.customRefreshExpiresS
			}
			resp := map[string]any{
				"access_token":  nextAT,
				"refresh_token": nextRT,
				"token_type":    "Bearer",
				"expires_in":    expiresIn,
			}
			switch sp.refreshMode {
			case "no-id-token":
				// Omit id_token entirely (valid OAuth 2.0 / OIDC refresh response).
			case "empty-id-token":
				resp["id_token"] = ""
			case "numeric-id-token":
				resp["id_token"] = 12345
			case "missing-access-token":
				delete(resp, "access_token")
			default:
				resp["id_token"] = signTestJWT(sp.t, signKey, "RS256", "fixture-rot", claims)
			}
			if sp.refreshMode == "future-earliest-num" {
				resp["earliest_refresh_at"] = now + 1800
			} else if sp.refreshMode == "future-earliest-str" {
				resp["earliest_refresh_at"] = time.Unix(now+1800, 0).UTC().Format(time.RFC3339)
			}
			_ = json.NewEncoder(w).Encode(resp)

		default:
			http.Error(w, `{"error":"unsupported_grant_type"}`, http.StatusBadRequest)
		}

	case "/api/accounts/oauth/revoke":
		sp.revokeAttempts++
		_ = r.ParseForm()
		tok := r.Form.Get("token")
		if r.Form.Get("client_id") != sp.clientID || r.Form.Get("token_type_hint") != "refresh_token" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch sp.revokeMode {
		case "400":
			w.WriteHeader(http.StatusBadRequest)
			return
		case "500-always":
			w.WriteHeader(http.StatusInternalServerError)
			return
		case "500-once":
			sp.revoke500Attempts++
			if sp.revoke500Attempts == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		case "202":
			delete(sp.activeRefresh, tok)
			sp.revokedTokens = append(sp.revokedTokens, tok)
			w.WriteHeader(http.StatusAccepted)
			return
		case "204":
			delete(sp.activeRefresh, tok)
			sp.revokedTokens = append(sp.revokedTokens, tok)
			w.WriteHeader(http.StatusNoContent)
			return
		case "lost-response":
			delete(sp.activeRefresh, tok)
			sp.revokedTokens = append(sp.revokedTokens, tok)
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, hErr := hj.Hijack(); hErr == nil {
					_ = conn.Close()
					return
				}
			}
			return
		}
		delete(sp.activeRefresh, tok)
		sp.revokedTokens = append(sp.revokedTokens, tok)
		w.WriteHeader(http.StatusOK)

	case "/v1/models":
		sp.modelsCount++
		authHdr := r.Header.Get("Authorization")
		if strings.HasPrefix(authHdr, "Bearer ") {
			sp.seenAccessTokens = append(sp.seenAccessTokens, strings.TrimPrefix(authHdr, "Bearer "))
		}
		if sp.modelsHandler != nil {
			h := sp.modelsHandler
			sp.mu.Unlock()
			h(w, r)
			sp.mu.Lock()
			return
		}
		switch sp.modelsMode {
		case "401":
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "invalid_token"}})
			return
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			return
		case "lost-response":
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, hErr := hj.Hijack(); hErr == nil {
					_ = conn.Close()
					return
				}
			}
			return
		case "empty", "missing-model":
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []any{}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"models": []map[string]any{
				{"slug": "hidden-model", "display_name": "Hidden", "visibility": "hide"},
				{"slug": DefaultModel, "display_name": "GPT-6.2 Sol", "visibility": "list"},
			},
		})
	default:
		http.NotFound(w, r)
	}
}

func (sp *syntheticProvider) browserCallback(t *testing.T, checkNegative bool) func(context.Context, string) error {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	return func(_ context.Context, rawURL string) error {
		u, err := url.Parse(rawURL)
		if err != nil {
			return err
		}
		q := u.Query()
		sp.mu.Lock()
		sp.expectedChallenge = q.Get("code_challenge")
		sp.expectedNonce = q.Get("nonce")
		sp.expectedRedirect = q.Get("redirect_uri")
		code := sp.authCode
		sp.mu.Unlock()

		cbURL, err := url.Parse(q.Get("redirect_uri"))
		if err != nil {
			return err
		}
		state := q.Get("state")

		go func() {
			if checkNegative {
				// POST must be rejected 404.
				postReq, _ := http.NewRequest(http.MethodPost, cbURL.String()+"?code="+code+"&state="+url.QueryEscape(state), nil)
				if resp, err := client.Do(postReq); err != nil || resp.StatusCode != http.StatusNotFound {
					t.Errorf("POST callback: resp=%v err=%v", resp, err)
				} else {
					if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
						t.Errorf("missing security headers on callback response: %v", resp.Header)
					}
					resp.Body.Close()
				}
				// Wrong path must be rejected 404.
				wrongPath := "http://" + cbURL.Host + "/wrong-path?code=" + code + "&state=" + url.QueryEscape(state)
				if resp, err := client.Get(wrongPath); err != nil || resp.StatusCode != http.StatusNotFound {
					t.Errorf("wrong path callback: resp=%v err=%v", resp, err)
				} else {
					resp.Body.Close()
				}
				// Wrong Host header must be rejected 404.
				wrongHostReq, _ := http.NewRequest(http.MethodGet, cbURL.String()+"?code="+code+"&state="+url.QueryEscape(state), nil)
				wrongHostReq.Host = "evil.example"
				if resp, err := client.Do(wrongHostReq); err != nil || resp.StatusCode != http.StatusNotFound {
					t.Errorf("wrong Host callback: resp=%v err=%v", resp, err)
				} else {
					resp.Body.Close()
				}
				// Wrong state must be rejected 400 without consuming the transaction.
				if resp, err := client.Get(cbURL.String() + "?code=" + code + "&state=wrong-state"); err != nil || resp.StatusCode != http.StatusBadRequest {
					t.Errorf("wrong state callback: resp=%v err=%v", resp, err)
				} else {
					resp.Body.Close()
				}
			}
			// Valid callback completes sign-in.
			okURL := cbURL.String() + "?code=" + code + "&state=" + url.QueryEscape(state)
			if resp, err := client.Get(okURL); err != nil || resp.StatusCode != http.StatusOK {
				t.Errorf("valid callback: resp=%v err=%v", resp, err)
			} else {
				resp.Body.Close()
			}
		}()
		return nil
	}
}

func TestFileStorePermissionsOwnershipAndSymlinkRejection(t *testing.T) {
	service := evalTempServiceDir(t)
	storeDir := filepath.Join(service, "siwc")
	ctx := t.Context()

	s, err := openFileStore(ctx, storeDir, true, nil)
	if err != nil {
		t.Fatalf("openFileStore create: %v", err)
	}
	payload := []byte(`{"clientId":"oaiapp_fixture","subject":"acct-1","status":"connected"}`)
	if err := s.write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := s.close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	for path, wantMode := range map[string]os.FileMode{
		storeDir:                                0o700,
		filepath.Join(storeDir, "session.lock"): 0o600,
		filepath.Join(storeDir, "session.json"): 0o600,
	} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("lstat %s: %v", path, err)
		}
		if info.Mode()&permMask != wantMode {
			t.Fatalf("%s mode = %04o, want %04o", path, info.Mode()&permMask, wantMode)
		}
	}

	for _, bad := range []string{
		"",
		"relative/siwc",
		"/nix/store/00000000000000000000000000000000-basecamp/siwc",
		"/",
		service + "/../service/siwc",
		"/private/tmp/direct-siwc-unsafe",
	} {
		if _, err := openFileStore(ctx, bad, false, nil); !errors.Is(err, ErrUnsafeStore) {
			t.Fatalf("accepted unsafe path %q: err=%v", bad, err)
		}
	}

	linkDir := filepath.Join(service, "siwc-link")
	if err := os.Symlink(storeDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := openFileStore(ctx, linkDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("followed store directory symlink: %v", err)
	}
	if _, err := openFileStore(ctx, filepath.Join(linkDir, "nested"), false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("followed ancestor symlink: %v", err)
	}

	for _, perm := range []os.FileMode{0o755, 0o750, 0o770, 0o707, 0o500} {
		if err := os.Chmod(storeDir, perm); err != nil {
			t.Fatal(err)
		}
		if _, err := openFileStore(ctx, storeDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
			t.Fatalf("accepted store dir mode %04o: err=%v", perm, err)
		}
	}
	if err := os.Chmod(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(service, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := openFileStore(ctx, storeDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("accepted parent dir mode 0755: err=%v", err)
	}
	if err := os.Chmod(service, 0o700); err != nil {
		t.Fatal(err)
	}

	sessionFile := filepath.Join(storeDir, "session.json")
	for _, perm := range []os.FileMode{0o644, 0o640, 0o660, 0o604, 0o400, 0o700} {
		if err := os.Chmod(sessionFile, perm); err != nil {
			t.Fatal(err)
		}
		st, err := openFileStore(ctx, storeDir, false, nil)
		if err != nil {
			t.Fatalf("openStore for file perm check: %v", err)
		}
		_, readErr := st.read()
		writeErr := st.write(payload)
		_ = st.close()
		if !errors.Is(readErr, ErrUnsafeStore) || !errors.Is(writeErr, ErrUnsafeStore) {
			t.Fatalf("accepted credential file mode %04o: readErr=%v writeErr=%v", perm, readErr, writeErr)
		}
	}
	if err := os.Chmod(sessionFile, 0o600); err != nil {
		t.Fatal(err)
	}

	other := filepath.Join(service, "outside.json")
	if err := os.WriteFile(other, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(sessionFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, sessionFile); err != nil {
		t.Fatal(err)
	}
	st, err := openFileStore(ctx, storeDir, false, nil)
	if err != nil {
		t.Fatalf("openStore for symlink file check: %v", err)
	}
	if _, err := st.read(); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("read followed credential symlink: %v", err)
	}
	if err := st.write(payload); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("write replaced credential symlink: %v", err)
	}
	if err := st.remove(); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("remove touched credential symlink: %v", err)
	}
	_ = st.close()
	_ = os.Remove(sessionFile)

	lockFile := filepath.Join(storeDir, "session.lock")
	if err := os.Chmod(lockFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openFileStore(ctx, storeDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("accepted broad lock file mode 0644: %v", err)
	}
	_ = os.Remove(lockFile)
	if err := os.Symlink(other, lockFile); err != nil {
		t.Fatal(err)
	}
	if _, err := openFileStore(ctx, storeDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("followed lock file symlink: %v", err)
	}
	_ = os.Remove(lockFile)

	wrongUID := ownerID{uid: uint32(os.Geteuid()) + 1, gid: uint32(os.Getegid())}
	if _, err := openFileStore(ctx, storeDir, false, &storeHooks{owner: &wrongUID}); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("accepted mismatched UID: %v", err)
	}
	wrongGID := ownerID{uid: uint32(os.Geteuid()), gid: uint32(os.Getegid()) + 1}
	if _, err := openFileStore(ctx, storeDir, false, &storeHooks{owner: &wrongGID}); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("accepted mismatched GID: %v", err)
	}
}

func TestFileStoreMacOSExtendedACLRejection(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS extended ACL verification applies to darwin")
	}
	service := evalTempServiceDir(t)
	storeDir := filepath.Join(service, "siwc")
	regPath := filepath.Join(service, "registration.json")
	if err := os.WriteFile(regPath, []byte(`{"hostId":"urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c","clientId":"oaiapp_fixture","subject":"acct-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	s, err := openFileStore(ctx, storeDir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"clientId":"oaiapp_fixture","subject":"acct-1","status":"connected"}`)
	if err := s.write(payload); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}

	addACL := func(target, rule string) {
		t.Helper()
		if out, err := exec.Command("/bin/chmod", "+a", rule, target).CombinedOutput(); err != nil {
			t.Fatalf("chmod +a on %s: %v %s", target, err, out)
		}
	}
	clearACL := func(target string) {
		t.Helper()
		if out, err := exec.Command("/bin/chmod", "-N", target).CombinedOutput(); err != nil {
			t.Fatalf("chmod -N on %s: %v %s", target, err, out)
		}
	}

	// 1. Extended ACL on service parent directory must be rejected.
	addACL(service, "everyone allow list")
	if _, err := openFileStore(ctx, storeDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("accepted extended ACL on parent directory: err=%v", err)
	}
	clearACL(service)

	// 2. Extended ACL on store directory must be rejected.
	addACL(storeDir, "everyone allow list")
	if _, err := openFileStore(ctx, storeDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("accepted extended ACL on store directory: err=%v", err)
	}
	clearACL(storeDir)

	// 3. Extended ACL on session.lock must be rejected.
	lockPath := filepath.Join(storeDir, "session.lock")
	addACL(lockPath, "everyone allow read")
	if _, err := openFileStore(ctx, storeDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("accepted extended ACL on session.lock: err=%v", err)
	}
	clearACL(lockPath)

	// 4. Extended ACL on session.json must be rejected for read, write, and remove.
	sessionPath := filepath.Join(storeDir, "session.json")
	addACL(sessionPath, "everyone allow read")
	st, err := openFileStore(ctx, storeDir, false, nil)
	if err != nil {
		t.Fatalf("openFileStore for session.json ACL check: %v", err)
	}
	if _, err := st.read(); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("read accepted extended ACL on session.json: err=%v", err)
	}
	if err := st.write(payload); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("write accepted extended ACL on session.json: err=%v", err)
	}
	if err := st.remove(); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("remove accepted extended ACL on session.json: err=%v", err)
	}
	_ = st.close()
	clearACL(sessionPath)

	// 5. Extended ACL on registration.json must be rejected.
	owner, err := currentOwner()
	if err != nil {
		t.Fatal(err)
	}
	addACL(regPath, "everyone allow read")
	if _, err := readRegistration(regPath, owner); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("readRegistration accepted extended ACL: err=%v", err)
	}
	clearACL(regPath)
	if _, err := readRegistration(regPath, owner); err != nil {
		t.Fatalf("readRegistration failed after clearing ACL: %v", err)
	}
}

func TestFileStoreAtomicWriteAndInterruptedTempCleanup(t *testing.T) {
	service := evalTempServiceDir(t)
	storeDir := filepath.Join(service, "siwc")
	ctx := t.Context()

	initial := []byte(`{"clientId":"oaiapp_fixture","subject":"acct-1","status":"connected","seq":1}`)
	next := []byte(`{"clientId":"oaiapp_fixture","subject":"acct-1","status":"connected","seq":2}`)

	s, err := openFileStore(ctx, storeDir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.write(initial); err != nil {
		t.Fatal(err)
	}
	_ = s.close()

	var seenTmp string
	s, err = openFileStore(ctx, storeDir, false, &storeHooks{
		beforeRename: func(_ int, tmpPath string, _ []byte) error {
			seenTmp = tmpPath
			return errors.New("simulated crash before rename")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.write(next); err == nil {
		t.Fatal("expected simulated interrupted write error")
	}
	if seenTmp == "" {
		t.Fatal("beforeRename hook was not called")
	}
	if _, err := os.Lstat(seenTmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary file was not cleaned up after failed write: %v", err)
	}
	got, err := s.read()
	if err != nil || string(got) != string(initial) {
		t.Fatalf("original credential corrupted after interrupted write: got=%q err=%v", got, err)
	}
	_ = s.close()

	orphan := filepath.Join(storeDir, ".session-deadbeef.tmp")
	if err := os.WriteFile(orphan, []byte(`{"partial":`), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(service, "keep-me")
	if err := os.WriteFile(outside, []byte("intact"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkTmp := filepath.Join(storeDir, ".session-symlink.tmp")
	if err := os.Symlink(outside, symlinkTmp); err != nil {
		t.Fatal(err)
	}

	s, err = openFileStore(ctx, storeDir, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err = s.read()
	_ = s.close()
	if err != nil || string(got) != string(initial) {
		t.Fatalf("read after orphan cleanup failed: got=%q err=%v", got, err)
	}
	if _, err := os.Lstat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphaned temp file was not cleaned up: %v", err)
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "intact" {
		t.Fatalf("symlink target was disturbed: %v %q", err, data)
	}
	_ = os.Remove(symlinkTmp)

	if err := os.WriteFile(filepath.Join(storeDir, "session.json"), []byte(`{"truncated`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = openFileStore(ctx, storeDir, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.read(); err == nil {
		t.Fatal("accepted corrupted session.json")
	}
	_ = s.close()
}

func TestFileStoreSimultaneousPersistenceInvalidationAndRemovalFailure(t *testing.T) {
	service := evalTempServiceDir(t)
	storeDir := filepath.Join(service, "siwc")
	regPath := filepath.Join(service, "registration.json")
	const (
		hostID   = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c"
		clientID = "oaiapp_quarantine_fixture"
		subject  = "acct-quarantine"
	)
	if err := os.WriteFile(regPath, []byte(fmt.Sprintf(`{"hostId":%q,"clientId":%q,"subject":%q}`, hostID, clientID, subject)), 0o600); err != nil {
		t.Fatal(err)
	}

	sp := newSyntheticProvider(t, clientID, subject)
	cfg := Config{
		Registration: regPath,
		StoreDir:     storeDir,
		Authorize:    sp.browserCallback(t, false),
		client:       sp.newClient(nil),
	}
	ctx := t.Context()

	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("enroll failed: %v", err)
	}

	// Expire access token so access attempts refresh rotation.
	sessionPath := filepath.Join(storeDir, "session.json")
	expireSessionFile(t, sessionPath)

	// Allow write #1 (durable refresh_in_progress intent), then inject
	// simultaneous failure on ALL subsequent disk mutations: replacement write,
	// reauth_required marker write, AND unlink remove, while remote revocation
	// also fails.
	sp.mu.Lock()
	sp.revokeMode = "500-always"
	sp.mu.Unlock()
	failAllCfg := cfg
	failAllCfg.Authorize = nil
	failAllCfg.hooks = &storeHooks{
		beforeWrite: func(call int, _ []byte) error {
			if call >= 2 {
				return errors.New("simulated EROFS write")
			}
			return nil
		},
		beforeRemove: func() error { return errors.New("simulated EROFS remove") },
	}
	tok, err := failAllCfg.Action(ctx, "access")
	if tok != "" || !errors.Is(err, ErrRotationStorage) || !errors.Is(err, ErrRevocationUnconfirmed) {
		t.Fatalf("expected ErrRotationStorage+ErrRevocationUnconfirmed, got tok=%q err=%v", tok, err)
	}

	// Verify session.json on disk is durably in refresh_in_progress with ZERO tokens.
	raw, err := os.ReadFile(sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"status":"refresh_in_progress"`) || strings.Contains(string(raw), "secret-") {
		t.Fatalf("expected tokenless refresh_in_progress on disk, got: %s", raw)
	}

	// Even when the filesystem becomes healthy again (no hooks and zero in-memory
	// quarantine), subsequent access and enroll MUST fail closed without contacting
	// the provider or reusing the consumed refresh token.
	sp.mu.Lock()
	refreshesBefore := sp.refreshCount
	modelsBefore := sp.modelsCount
	sp.mu.Unlock()

	healthyCfg := cfg
	healthyCfg.Authorize = nil
	if tok, err := healthyCfg.Action(ctx, "access"); tok != "" || !errors.Is(err, ErrRenewalFailed) {
		t.Fatalf("refresh_in_progress allowed access reuse: tok=%q err=%v", tok, err)
	}
	if _, err := cfg.Action(ctx, "enroll"); err == nil {
		t.Fatal("reauth_required with unconfirmed revocation allowed enroll before revoke cleanup")
	}
	sp.mu.Lock()
	if sp.refreshCount != refreshesBefore || sp.modelsCount != modelsBefore {
		sp.mu.Unlock()
		t.Fatal("fail-closed durable state contacted provider instead of refusing reuse")
	}
	sp.revokeMode = ""
	sp.mu.Unlock()

	// Explicit revoke cleans up the local file with warning about unconfirmed revocation.
	if _, err := healthyCfg.Action(ctx, "revoke"); err == nil {
		t.Fatal("expected warning on revoke of unconfirmed interrupted refresh")
	}
	if _, statErr := os.Lstat(sessionPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("session.json remained after revoke cleanup: %v", statErr)
	}
	// Fresh enroll now succeeds cleanly.
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("re-enroll after cleanup failed: %v", err)
	}
}

func expireSessionFile(t *testing.T, sessionPath string) {
	t.Helper()
	raw, err := os.ReadFile(sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	rec["credentials"].(map[string]any)["expiresAt"] = float64(1)
	updated, _ := json.Marshal(rec)
	if err := os.WriteFile(sessionPath, updated, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestActionLifecycleRotationRecoveryAndFailClosed(t *testing.T) {
	service := evalTempServiceDir(t)
	storeDir := filepath.Join(service, "siwc")
	regPath := filepath.Join(service, "registration.json")
	const (
		hostID   = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c"
		clientID = "oaiapp_lifecycle_fixture"
		subject  = "acct-lifecycle"
	)
	if err := os.WriteFile(regPath, []byte(fmt.Sprintf(`{"hostId":%q,"clientId":%q,"subject":%q}`, hostID, clientID, subject)), 0o600); err != nil {
		t.Fatal(err)
	}

	sp := newSyntheticProvider(t, clientID, subject)
	cfg := Config{
		Registration: regPath,
		StoreDir:     storeDir,
		client:       sp.newClient(nil),
	}
	ctx := t.Context()

	// 1. Access before enrollment fails closed with ErrSessionMissing.
	if _, err := cfg.Action(ctx, "access"); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("access before enroll: got %v, want ErrSessionMissing", err)
	}

	// 2. Enroll requires Authorize handler.
	if _, err := cfg.Action(ctx, "enroll"); err == nil {
		t.Fatal("enroll succeeded without Authorize handoff")
	}

	// 3. Successful enrollment exercises cross-context callback restrictions and persists 0600 session.json.
	var handedURL string
	cb := sp.browserCallback(t, true)
	cfg.Authorize = func(c context.Context, rawURL string) error {
		handedURL = rawURL
		return cb(c, rawURL)
	}
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("enroll failed: %v", err)
	}
	if !strings.HasPrefix(handedURL, "https://auth.openai.com/api/accounts/authorize?") {
		t.Fatalf("unexpected authorize URL handoff: %q", handedURL)
	}
	// Replay of callback after completion must fail (listener closed).
	sp.mu.Lock()
	replayURL := sp.expectedRedirect + "?code=" + sp.authCode + "&state=replay"
	sp.mu.Unlock()
	if resp, err := (&http.Client{Timeout: time.Second}).Get(replayURL); err == nil {
		resp.Body.Close()
		t.Fatal("callback listener accepted request after enrollment completed")
	}

	// 4. Duplicate enrollment is refused while active session exists.
	if _, err := cfg.Action(ctx, "enroll"); err == nil {
		t.Fatal("duplicate enroll succeeded while session was active")
	}

	// 5. Repeated access (with fresh Config/Client simulating restart) reuses enrolled session without refresh.
	freshCfg := func() Config {
		return Config{
			Registration: regPath,
			StoreDir:     storeDir,
			client:       sp.newClient(nil),
		}
	}
	for i := 0; i < 2; i++ {
		tok, err := freshCfg().Action(ctx, "access")
		if err != nil || tok != "secret-access-init" {
			t.Fatalf("access %d: tok=%q err=%v", i, tok, err)
		}
	}
	sp.mu.Lock()
	if sp.refreshCount != 0 {
		sp.mu.Unlock()
		t.Fatalf("expected 0 refreshes for fresh token, got %d", sp.refreshCount)
	}
	sp.mu.Unlock()

	// 6. JWKS outage after pendingRefresh checkpoint recovers cleanly on fresh client
	//    without re-sending the consumed refresh token.
	sessionPath := filepath.Join(storeDir, "session.json")
	expireSessionFile(t, sessionPath)
	sp.mu.Lock()
	sp.jwksMode = "503"
	sp.mu.Unlock()
	if tok, err := freshCfg().Action(ctx, "access"); !errors.Is(err, ErrRenewalFailed) || tok != "" {
		t.Fatalf("expected ErrRenewalFailed during JWKS 503, got tok=%q err=%v", tok, err)
	}
	raw, err := os.ReadFile(sessionPath)
	if err != nil || !strings.Contains(string(raw), `"pendingRefresh"`) {
		t.Fatalf("checkpoint not persisted on disk: %v %s", err, raw)
	}
	sp.mu.Lock()
	if sp.refreshCount != 1 {
		sp.mu.Unlock()
		t.Fatalf("expected 1 refresh before JWKS outage, got %d", sp.refreshCount)
	}
	sp.jwksMode = "rotated"
	sp.mu.Unlock()

	// Recovery promotes checkpoint without calling /oauth/token again.
	tok, err := freshCfg().Action(ctx, "access")
	if err != nil || tok != "secret-access-rot-1" {
		t.Fatalf("checkpoint recovery failed: tok=%q err=%v", tok, err)
	}
	sp.mu.Lock()
	if sp.refreshCount != 1 {
		sp.mu.Unlock()
		t.Fatalf("recovery re-sent refresh token: refreshes=%d", sp.refreshCount)
	}
	sp.mu.Unlock()
	raw, err = os.ReadFile(sessionPath)
	if err != nil || strings.Contains(string(raw), `"pendingRefresh"`) {
		t.Fatalf("pendingRefresh was not cleared after verified recovery: %s", raw)
	}

	// 7. Concurrent refresh attempts (5 goroutines) serialize cleanly: exactly 1 refresh!
	expireSessionFile(t, sessionPath)
	var wg sync.WaitGroup
	tokens := make([]string, 5)
	errs := make([]error, 5)
	for i := range tokens {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tokens[idx], errs[idx] = freshCfg().Action(ctx, "access")
		}(i)
	}
	wg.Wait()
	for i := range tokens {
		if errs[i] != nil || tokens[i] != "secret-access-rot-2" {
			t.Fatalf("concurrent caller %d got tok=%q err=%v", i, tokens[i], errs[i])
		}
	}
	sp.mu.Lock()
	if sp.refreshCount != 2 {
		sp.mu.Unlock()
		t.Fatalf("concurrent refresh not serialized: refreshes=%d, want 2", sp.refreshCount)
	}
	sp.mu.Unlock()

	// 8. Independent review finding #1: Remote access-token rejection (HTTP 401 on models)
	//    strips the rejected access token from session.json so subsequent calls NEVER reuse it!
	sp.mu.Lock()
	sp.modelsMode = "401"
	sp.seenAccessTokens = nil
	sp.mu.Unlock()
	if tok, err := freshCfg().Action(ctx, "access"); !errors.Is(err, ErrSessionInvalid) || tok != "" {
		t.Fatalf("expected ErrSessionInvalid on models 401, got tok=%q err=%v", tok, err)
	}
	raw, err = os.ReadFile(sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret-access-rot-2") {
		t.Fatalf("rejected access token remained persisted in session.json: %s", raw)
	}
	// Also verify a misbehaving server re-issuing the exact same rejected access token is denied.
	sp.mu.Lock()
	sp.modelsMode = ""
	sp.refreshMode = "reuse-access"
	sp.reissuedAccessToken = "secret-access-rot-2"
	sp.seenAccessTokens = nil
	sp.mu.Unlock()
	if tok, err := freshCfg().Action(ctx, "access"); !errors.Is(err, ErrSessionInvalid) || tok != "" {
		t.Fatalf("expected ErrSessionInvalid when server re-issued rejected access token, got tok=%q err=%v", tok, err)
	}
	sp.mu.Lock()
	if len(sp.seenAccessTokens) != 0 {
		sp.mu.Unlock()
		t.Fatalf("re-issued rejected access token was sent to /v1/models: %v", sp.seenAccessTokens)
	}
	sp.refreshMode = ""
	sp.reissuedAccessToken = ""
	sp.mu.Unlock()
	// Next call refreshes cleanly with a brand-new access token.
	expireSessionFile(t, sessionPath)
	tok, err = freshCfg().Action(ctx, "access")
	if err != nil || tok != "secret-access-rot-4" {
		t.Fatalf("fresh refresh after rejected token failed: tok=%q err=%v", tok, err)
	}

	// 9. Rotation persistence failure at CALL 2 (replacement_pending_verification write
	//    after refresh_in_progress intent) revokes rotated grant, purges session.json,
	//    and fails closed so revoked credentials are never reused.
	expireSessionFile(t, sessionPath)
	failCall2 := freshCfg()
	var writeAttempts atomic.Int32
	failCall2.hooks = &storeHooks{
		beforeWrite: func(call int, _ []byte) error {
			writeAttempts.Add(1)
			if call == 2 {
				return errors.New("simulated disk failure on replacement write")
			}
			return nil
		},
	}
	tok, err = failCall2.Action(ctx, "access")
	if tok != "" || !errors.Is(err, ErrRotationStorage) || !errors.Is(err, ErrRevokedAfterStorageFailure) {
		t.Fatalf("expected rotation storage + revoked error, got tok=%q err=%v", tok, err)
	}
	if strings.Contains(err.Error(), "secret-refresh") || strings.Contains(err.Error(), "secret-access") {
		t.Fatalf("credential leaked in error message: %v", err)
	}
	if _, statErr := os.Lstat(sessionPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("revoked session file was left behind: %v", statErr)
	}
	if _, err := freshCfg().Action(ctx, "access"); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("next access did not fail closed with ErrSessionMissing: %v", err)
	}

	// 10. Re-enroll, then test rotation persistence failure on CALL 2 (replacement
	//     checkpoint) when provider revocation ALSO fails: must fail closed and
	//     persist tokenless reauth_required (revocation_confirmed=false).
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("re-enroll failed: %v", err)
	}
	expireSessionFile(t, sessionPath)
	sp.mu.Lock()
	sp.revokeMode = "400"
	sp.mu.Unlock()
	failCall2RevokeFail := freshCfg()
	failCall2RevokeFail.hooks = &storeHooks{
		beforeWrite: func(call int, _ []byte) error {
			if call == 2 {
				return errors.New("simulated disk failure on checkpoint")
			}
			return nil
		},
	}
	tok, err = failCall2RevokeFail.Action(ctx, "access")
	if tok != "" || !errors.Is(err, ErrRotationStorage) || errors.Is(err, ErrRevokedAfterStorageFailure) || !errors.Is(err, ErrRevocationUnconfirmed) {
		t.Fatalf("expected ErrRotationStorage+ErrRevocationUnconfirmed without confirmed revocation, got tok=%q err=%v", tok, err)
	}
	raw, err = os.ReadFile(sessionPath)
	if err != nil || !strings.Contains(string(raw), `"reauth_required"`) ||
		!strings.Contains(string(raw), `"reason":"revocation_unconfirmed"`) ||
		strings.Contains(string(raw), `"revocation_confirmed":true`) ||
		strings.Contains(string(raw), "secret-") {
		t.Fatalf("expected tokenless unconfirmed-revocation marker, got %v %s", err, raw)
	}
	sp.mu.Lock()
	refreshesBeforeDenied := sp.refreshCount
	sp.mu.Unlock()
	if tok, err := freshCfg().Action(ctx, "access"); tok != "" || !errors.Is(err, ErrRenewalFailed) {
		t.Fatalf("invalidated session was reused: tok=%q err=%v", tok, err)
	}
	sp.mu.Lock()
	if sp.refreshCount != refreshesBeforeDenied {
		sp.mu.Unlock()
		t.Fatal("invalidated session contacted provider instead of failing closed")
	}
	sp.mu.Unlock()
	// Enroll refuses while unconfirmed revocation marker is present; revoke clears it with warning.
	if _, err := cfg.Action(ctx, "enroll"); err == nil {
		t.Fatal("enroll silently overwrote unconfirmed revocation marker")
	}
	if _, err := freshCfg().Action(ctx, "revoke"); err == nil {
		t.Fatal("revoke failed to warn about unconfirmed remote revocation")
	}
	if _, statErr := os.Lstat(sessionPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("revoke did not clear local unconfirmed marker: %v", statErr)
	}

	// 11. Independent review finding #2: Permanent provider credential rejection (invalid_grant)
	//     must be distinguished from confirmed remote revocation (revocation_confirmed MUST be false,
	//     reason MUST be credential_rejected!).
	sp.mu.Lock()
	sp.revokeMode = ""
	sp.mu.Unlock()
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("re-enroll 2 failed: %v", err)
	}
	expireSessionFile(t, sessionPath)
	sp.mu.Lock()
	sp.refreshMode = "invalid_grant"
	sp.mu.Unlock()
	if tok, err := freshCfg().Action(ctx, "access"); tok != "" || !errors.Is(err, ErrRenewalFailed) {
		t.Fatalf("expected ErrRenewalFailed on invalid_grant, got tok=%q err=%v", tok, err)
	}
	raw, err = os.ReadFile(sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	inv, revConf, reason := inspectInvalidatedRecord(raw)
	if !inv || revConf || reason != reasonCredentialRejected || strings.Contains(string(raw), "secret-") {
		t.Fatalf("invalid_grant was not distinguished from confirmed revocation: inv=%v revConf=%v reason=%q raw=%s", inv, revConf, reason, raw)
	}
	// Subsequent access fails closed immediately without touching the provider.
	if tok, err := freshCfg().Action(ctx, "access"); tok != "" || !errors.Is(err, ErrRenewalFailed) {
		t.Fatalf("subsequent access after provider rejection: tok=%q err=%v", tok, err)
	}
	// Re-enroll is allowed cleanly after provider already rejected the refresh token.
	sp.mu.Lock()
	sp.refreshMode = ""
	sp.mu.Unlock()
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("re-enroll after credential_rejected failed: %v", err)
	}

	// 12. Explicit revocation retries once on 5xx, confirms HTTP 200, and removes session.json.
	sp.mu.Lock()
	sp.revokeMode = "500-once"
	sp.revoke500Attempts = 0
	sp.mu.Unlock()
	if _, err := freshCfg().Action(ctx, "revoke"); err != nil {
		t.Fatalf("explicit revoke with 500-once retry failed: %v", err)
	}
	if _, statErr := os.Lstat(sessionPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("explicit revoke left session.json behind: %v", statErr)
	}
	if _, err := freshCfg().Action(ctx, "access"); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("access after explicit revoke: %v", err)
	}
}

func TestProtocolComplianceAndEdgeCases(t *testing.T) {
	service := evalTempServiceDir(t)
	storeDir := filepath.Join(service, "siwc")
	regPath := filepath.Join(service, "registration.json")
	const (
		hostID   = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c"
		clientID = "oaiapp_protocol_fixture"
		subject  = "acct-protocol"
	)
	if err := os.WriteFile(regPath, []byte(fmt.Sprintf(`{"hostId":%q,"clientId":%q,"subject":%q}`, hostID, clientID, subject)), 0o600); err != nil {
		t.Fatal(err)
	}

	sp := newSyntheticProvider(t, clientID, subject)
	ctx := t.Context()

	// 1. Discovery origin mismatch and redirects must fail closed.
	for _, dMode := range []string{"bad-origin", "redirect", "500"} {
		sp.mu.Lock()
		sp.discoveryMode = dMode
		sp.mu.Unlock()
		c := sp.newClient(nil)
		if _, err := c.Discover(ctx); err == nil {
			t.Fatalf("discovery mode %q unexpectedly succeeded", dMode)
		}
	}
	sp.mu.Lock()
	sp.discoveryMode = ""
	sp.mu.Unlock()

	// 2. ID token negative validation matrix on enrollment.
	for _, aMode := range []string{
		"wrong-sub", "wrong-nonce", "wrong-iss", "wrong-aud",
		"multi-aud-no-azp", "multi-aud-bad-azp", "alg-none",
		"nbf-future", "expired-id", "bad-sig", "missing-id-token", "missing-scope",
	} {
		t.Run("auth-"+aMode, func(t *testing.T) {
			sp.mu.Lock()
			sp.authMode = aMode
			sp.mu.Unlock()
			t.Cleanup(func() {
				sp.mu.Lock()
				sp.authMode = ""
				sp.mu.Unlock()
			})
			cfg := Config{
				Registration: regPath,
				StoreDir:     filepath.Join(service, "siwc-"+aMode),
				Authorize:    sp.browserCallback(t, false),
				client:       sp.newClient(nil),
			}
			if _, err := cfg.Action(ctx, "enroll"); err == nil {
				t.Fatalf("auth mode %q unexpectedly succeeded", aMode)
			}
		})
	}

	// 3. Multi-audience ID token WITH matching azp must succeed.
	sp.mu.Lock()
	sp.authMode = "multi-aud-ok-azp"
	sp.mu.Unlock()
	cfg := Config{
		Registration: regPath,
		StoreDir:     storeDir,
		Authorize:    sp.browserCallback(t, false),
		client:       sp.newClient(nil),
	}
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("multi-aud with matching azp failed: %v", err)
	}
	sp.mu.Lock()
	sp.authMode = ""
	sp.mu.Unlock()

	// 4. Refresh without replacement id_token persists and uses rotated credentials without JWKS call.
	sessionPath := filepath.Join(storeDir, "session.json")
	expireSessionFile(t, sessionPath)
	sp.mu.Lock()
	sp.refreshMode = "no-id-token"
	jwksBefore := sp.jwksCalls
	sp.mu.Unlock()
	noAuthCfg := Config{Registration: regPath, StoreDir: storeDir, client: sp.newClient(nil)}
	tok, err := noAuthCfg.Action(ctx, "access")
	if err != nil || tok == "" {
		t.Fatalf("refresh without id_token failed: tok=%q err=%v", tok, err)
	}
	sp.mu.Lock()
	if sp.jwksCalls != jwksBefore {
		sp.mu.Unlock()
		t.Fatalf("refresh without id_token unnecessarily called JWKS")
	}
	sp.refreshMode = ""
	sp.mu.Unlock()

	// 5. All JWKS failure modes (503, malformed JSON, empty keys, missing kid, malformed RSA key)
	//    preserve pendingRefresh checkpoint and never re-send the refresh token.
	expireSessionFile(t, sessionPath)
	sp.mu.Lock()
	sp.customIDExpOffsetS = 60 // ID token valid for 60s when received
	refreshesStart := sp.refreshCount
	sp.mu.Unlock()
	for _, jMode := range []string{"503", "malformed", "empty", "missing-kid", "malformed-key"} {
		sp.mu.Lock()
		sp.jwksMode = jMode
		sp.mu.Unlock()
		if tok, err := (Config{Registration: regPath, StoreDir: storeDir, client: sp.newClient(nil)}).Action(ctx, "access"); tok != "" || !errors.Is(err, ErrRenewalFailed) {
			t.Fatalf("jwksMode %q: expected ErrRenewalFailed, got tok=%q err=%v", jMode, tok, err)
		}
		raw, err := os.ReadFile(sessionPath)
		if err != nil || !strings.Contains(string(raw), `"pendingRefresh"`) {
			t.Fatalf("jwksMode %q lost pendingRefresh checkpoint: %v %s", jMode, err, raw)
		}
	}
	sp.mu.Lock()
	if sp.refreshCount != refreshesStart+1 {
		sp.mu.Unlock()
		t.Fatalf("JWKS outage retries re-sent refresh token: got %d, want %d", sp.refreshCount, refreshesStart+1)
	}
	sp.jwksMode = "rotated"
	sp.customIDExpOffsetS = 0
	sp.mu.Unlock()

	// Recover in a fresh client with clock advanced 120s past ID-token expiry (while access token
	// is still valid for 1 hour): receivedAt checkpoint validation MUST still succeed!
	futureNow := func() time.Time { return time.Now().Add(120 * time.Second) }
	tok, err = (Config{Registration: regPath, StoreDir: storeDir, client: sp.newClient(futureNow)}).Action(ctx, "access")
	if err != nil || tok == "" {
		t.Fatalf("checkpoint recovery past ID-token expiry failed: tok=%q err=%v", tok, err)
	}

	// 6. Recovery with an already-expired checkpointed access token persists verified successor
	//    and NEVER sends the expired access token to /v1/models; next call refreshes cleanly.
	raw, _ := os.ReadFile(sessionPath)
	var rec SessionRecord
	_ = json.Unmarshal(raw, &rec)
	pastMs := time.Now().Add(-120 * time.Second).UnixMilli()
	rec.Status = StatusReplacementPendingVerification
	rec.PendingRefresh = &PendingRefresh{
		Credentials: StoredCredentials{
			AccessToken:  "expired-pending-access",
			RefreshToken: rec.Credentials.RefreshToken,
			ExpiresAt:    time.Now().Add(-30 * time.Second).UnixMilli(),
		},
		Scopes: rec.Scopes,
		IDToken: signTestJWT(t, sp.key, "RS256", "fixture-rot", map[string]any{
			"iss": DefaultIssuer, "aud": clientID, "sub": subject,
			"iat": pastMs / 1000, "exp": time.Now().Add(-60 * time.Second).Unix(),
		}),
		ReceivedAt: pastMs,
	}
	rec.Credentials = nil
	updated, _ := json.Marshal(&rec)
	_ = os.WriteFile(sessionPath, updated, 0o600)

	sp.mu.Lock()
	sp.seenAccessTokens = nil
	sp.mu.Unlock()
	if tok, err := (Config{Registration: regPath, StoreDir: storeDir, client: sp.newClient(nil)}).Action(ctx, "access"); tok != "" || !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid for expired recovered access token, got tok=%q err=%v", tok, err)
	}
	sp.mu.Lock()
	if len(sp.seenAccessTokens) != 0 {
		sp.mu.Unlock()
		t.Fatalf("expired recovered access token reached /v1/models: %v", sp.seenAccessTokens)
	}
	sp.mu.Unlock()
	// Pending checkpoint is now cleared, so next call renews cleanly!
	tok, err = (Config{Registration: regPath, StoreDir: storeDir, client: sp.newClient(nil)}).Action(ctx, "access")
	if err != nil || tok == "" {
		t.Fatalf("subsequent refresh after expired checkpoint recovery failed: tok=%q err=%v", tok, err)
	}

	// 7. earliest_refresh_at (both Unix seconds number and RFC3339 string) blocks early refresh.
	for _, eMode := range []string{"future-earliest-num", "future-earliest-str"} {
		rawEarliest, _ := os.ReadFile(sessionPath)
		var tmpRec map[string]any
		_ = json.Unmarshal(rawEarliest, &tmpRec)
		delete(tmpRec["credentials"].(map[string]any), "earliestRefreshAt")
		tmpRec["credentials"].(map[string]any)["expiresAt"] = float64(1)
		updEarliest, _ := json.Marshal(tmpRec)
		_ = os.WriteFile(sessionPath, updEarliest, 0o600)
		sp.mu.Lock()
		sp.refreshMode = eMode
		sp.mu.Unlock()
		if _, err := (Config{Registration: regPath, StoreDir: storeDir, client: sp.newClient(nil)}).Action(ctx, "access"); err != nil {
			t.Fatalf("refresh to set %s failed: %v", eMode, err)
		}
		sp.mu.Lock()
		sp.refreshMode = ""
		sp.mu.Unlock()
		expireSessionFile(t, sessionPath)
		if tok, err := (Config{Registration: regPath, StoreDir: storeDir, client: sp.newClient(nil)}).Action(ctx, "access"); tok != "" || !errors.Is(err, ErrRenewalNotReady) {
			t.Fatalf("%s did not return ErrRenewalNotReady: tok=%q err=%v", eMode, tok, err)
		}
	}

	// 8. Future/invalid pendingRefresh.receivedAt is rejected.
	if err := validatePendingRefresh(&PendingRefresh{
		Credentials: StoredCredentials{AccessToken: "a", RefreshToken: "r"},
		IDToken:     "id",
		ReceivedAt:  time.Now().Add(time.Hour).UnixMilli(),
	}, time.Now().UnixMilli()); err == nil {
		t.Fatal("accepted future pendingRefresh.receivedAt")
	}

	// 9. Refreshed ID token with invalid signature/issuer/audience/subject/expiry clears credentials
	//    and explicitly attempts revocation on the rotated refresh token.
	for _, rMode := range []string{"wrong-sig", "wrong-iss", "wrong-aud", "wrong-sub", "expired-id"} {
		t.Run("refresh-"+rMode, func(t *testing.T) {
			subStore := filepath.Join(service, "siwc-ref-"+rMode)
			subCfg := Config{
				Registration: regPath,
				StoreDir:     subStore,
				Authorize:    sp.browserCallback(t, false),
				client:       sp.newClient(nil),
			}
			if _, err := subCfg.Action(ctx, "enroll"); err != nil {
				t.Fatal(err)
			}
			expireSessionFile(t, filepath.Join(subStore, "session.json"))
			sp.mu.Lock()
			sp.refreshMode = rMode
			revBefore := len(sp.revokedTokens)
			sp.mu.Unlock()
			t.Cleanup(func() {
				sp.mu.Lock()
				sp.refreshMode = ""
				sp.mu.Unlock()
			})
			subCfg.Authorize = nil
			if tok, err := subCfg.Action(ctx, "access"); tok != "" || !errors.Is(err, ErrRenewalFailed) {
				t.Fatalf("refresh %q: expected ErrRenewalFailed, got tok=%q err=%v", rMode, tok, err)
			}
			raw, err := os.ReadFile(filepath.Join(subStore, "session.json"))
			if err != nil {
				t.Fatal(err)
			}
			inv, revConf, reason := inspectInvalidatedRecord(raw)
			if !inv || !revConf || reason != reasonRevocationConfirmed || strings.Contains(string(raw), "secret-") {
				t.Fatalf("refresh %q: expected confirmed-revoked tokenless marker after /revoke 200, got inv=%v revConf=%v reason=%q raw=%s", rMode, inv, revConf, reason, raw)
			}
			sp.mu.Lock()
			if len(sp.revokedTokens) != revBefore+1 {
				sp.mu.Unlock()
				t.Fatalf("refresh %q did not revoke rotated refresh token", rMode)
			}
			sp.mu.Unlock()
		})
	}

	// 10. Revoke while replacement_pending_verification is present revokes the pending successor refresh token.
	subStore := filepath.Join(service, "siwc-revoke-pending")
	subCfg := Config{
		Registration: regPath,
		StoreDir:     subStore,
		Authorize:    sp.browserCallback(t, false),
		client:       sp.newClient(nil),
	}
	if _, err := subCfg.Action(ctx, "enroll"); err != nil {
		t.Fatal(err)
	}
	subSessionPath := filepath.Join(subStore, "session.json")
	raw, _ = os.ReadFile(subSessionPath)
	var pendRec SessionRecord
	_ = json.Unmarshal(raw, &pendRec)
	pendRec.Status = StatusReplacementPendingVerification
	pendRec.Credentials = nil
	pendRec.PendingRefresh = &PendingRefresh{
		Credentials: StoredCredentials{AccessToken: "a", RefreshToken: "pending-successor-rt", ExpiresAt: time.Now().Add(time.Hour).UnixMilli()},
		Scopes:      pendRec.Scopes,
		IDToken:     "id",
		ReceivedAt:  time.Now().UnixMilli(),
	}
	updated, _ = json.Marshal(&pendRec)
	_ = os.WriteFile(subSessionPath, updated, 0o600)
	subCfg.Authorize = nil
	if _, err := subCfg.Action(ctx, "revoke"); err != nil {
		t.Fatalf("revoke with pendingRefresh failed: %v", err)
	}
	sp.mu.Lock()
	lastRevoked := sp.revokedTokens[len(sp.revokedTokens)-1]
	sp.mu.Unlock()
	if lastRevoked != "pending-successor-rt" {
		t.Fatalf("revoke sent %q instead of pending successor refresh token", lastRevoked)
	}

	// 11. Model catalog unavailable returns ErrEligibility without invalidating session.
	sp.mu.Lock()
	sp.modelsMode = "missing-model"
	sp.mu.Unlock()
	if _, err := subCfg.Action(ctx, "access"); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("expected ErrSessionMissing after revoke, got %v", err)
	}
	subCfg.Authorize = sp.browserCallback(t, false)
	if _, err := subCfg.Action(ctx, "enroll"); err != nil {
		t.Fatal(err)
	}
	subCfg.Authorize = nil
	if tok, err := subCfg.Action(ctx, "access"); tok != "" || !errors.Is(err, ErrEligibility) {
		t.Fatalf("expected ErrEligibility when model missing, got tok=%q err=%v", tok, err)
	}
	sp.mu.Lock()
	sp.modelsMode = ""
	sp.mu.Unlock()
	if tok, err := subCfg.Action(ctx, "access"); err != nil || tok == "" {
		t.Fatalf("session was wrongly invalidated after missing model: tok=%q err=%v", tok, err)
	}
}

func TestActionCrossProcessSerializationAndLockTimeout(t *testing.T) {
	if os.Getenv("BASECAMP_TEST_LOCK_HELPER") == "1" {
		s, err := openFileStore(t.Context(), os.Getenv("BASECAMP_TEST_STORE_DIR"), false, nil)
		if err != nil {
			os.Exit(2)
		}
		_, _ = os.Stdout.WriteString("locked\n")
		buf := make([]byte, 1)
		_, _ = os.Stdin.Read(buf)
		_ = s.close()
		os.Exit(0)
	}

	service := evalTempServiceDir(t)
	storeDir := filepath.Join(service, "siwc")
	s, err := openFileStore(t.Context(), storeDir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.write([]byte(`{"clientId":"oaiapp_fixture","subject":"acct-1","status":"connected"}`)); err != nil {
		t.Fatal(err)
	}
	_ = s.close()

	cmd := exec.Command(os.Args[0], "-test.run=^TestActionCrossProcessSerializationAndLockTimeout$")
	cmd.Env = append(os.Environ(), "BASECAMP_TEST_LOCK_HELPER=1", "BASECAMP_TEST_STORE_DIR="+storeDir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	ready := make([]byte, 7)
	if _, err := stdout.Read(ready); err != nil || string(ready) != "locked\n" {
		t.Fatalf("lock helper did not acquire lock: %q %v", ready, err)
	}

	shortCtx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
	defer cancel()
	if _, err := openFileStore(shortCtx, storeDir, false, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded while cross-process lock held, got %v", err)
	}

	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("lock helper exited with error: %v", err)
	}
	s, err = openFileStore(t.Context(), storeDir, false, nil)
	if err != nil {
		t.Fatalf("openFileStore after cross-process lock release: %v", err)
	}
	_ = s.close()
}

func TestValidateRegistrationAndAuthorizeURLRejection(t *testing.T) {
	service := evalTempServiceDir(t)
	regPath := filepath.Join(service, "registration.json")
	if err := os.WriteFile(regPath, []byte(`{"hostId":"urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c","clientId":"oaiapp_fixture","subject":"acct-1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Registration: regPath,
		StoreDir:     filepath.Join(service, "siwc"),
		Authorize:    func(context.Context, string) error { return nil },
	}
	if _, err := cfg.Action(t.Context(), "enroll"); err == nil {
		t.Fatal("accepted world-readable registration file")
	}

	// Reject non-OpenAI authorize URL, id_token_hint, localhost redirect, control chars.
	const hostID = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c"
	const clientID = "oaiapp_fixture"
	validBase := "https://auth.openai.com/api/accounts/authorize?response_type=code&client_id=" + clientID +
		"&ext_agent_host_id=" + url.QueryEscape(hostID) +
		"&code_challenge_method=S256&code_challenge=abc&state=s&nonce=n"
	for _, badURL := range []string{
		"https://evil.example/api/accounts/authorize?response_type=code",
		validBase + "&redirect_uri=" + url.QueryEscape("http://localhost:1455/auth/callback"),
		validBase + "&redirect_uri=" + url.QueryEscape("http://127.0.0.1:1455/callback"),
		validBase + "&redirect_uri=" + url.QueryEscape("http://127.0.0.1:1455/auth/callback") + "&id_token_hint=secret",
		validBase + "\n&redirect_uri=" + url.QueryEscape("http://127.0.0.1:1455/auth/callback"),
	} {
		if err := validateAuthorizeURLForIssuer(badURL, DefaultIssuer, clientID, hostID); err == nil {
			t.Fatalf("accepted invalid authorize URL: %q", badURL)
		}
	}
	if err := validateAuthorizeURLForIssuer(validBase+"&redirect_uri="+url.QueryEscape("http://127.0.0.1:1455/auth/callback"), DefaultIssuer, clientID, hostID); err != nil {
		t.Fatalf("rejected valid authorize URL: %v", err)
	}
}

func TestAdditionalProtocolAndReviewRegressions(t *testing.T) {
	// 1. Weak RSA JWK (<2048 bits) and even/small exponents are rejected.
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakN := base64.RawURLEncoding.EncodeToString(weakKey.PublicKey.N.Bytes())
	goodE := base64.RawURLEncoding.EncodeToString(big.NewInt(65537).Bytes())
	if _, err := parseRSAPublicJWK(weakN, goodE); err == nil {
		t.Fatal("accepted 1024-bit RSA JWK")
	}
	strongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	strongN := base64.RawURLEncoding.EncodeToString(strongKey.PublicKey.N.Bytes())
	evenE := base64.RawURLEncoding.EncodeToString(big.NewInt(65536).Bytes())
	if _, err := parseRSAPublicJWK(strongN, evenE); err == nil {
		t.Fatal("accepted even RSA exponent")
	}
	if _, err := parseRSAPublicJWK(strongN, goodE); err != nil {
		t.Fatalf("rejected valid 2048-bit RSA JWK: %v", err)
	}

	// 2. Callback with error=access_denied stops before token exchange.
	sp := newSyntheticProvider(t, "oaiapp_denied_fixture", "acct-denied")
	hc := &http.Client{Timeout: 5 * time.Second}
	client := sp.newClient(nil)
	_, err = client.Authorize(t.Context(), AuthorizeOptions{
		HostID:        sp.hostID,
		SavedClientID: sp.clientID,
		OpenBrowser: func(_ context.Context, rawURL string) error {
			u, _ := url.Parse(rawURL)
			q := u.Query()
			cb := q.Get("redirect_uri")
			state := q.Get("state")
			go func() {
				resp, reqErr := hc.Get(cb + "?error=access_denied&state=" + url.QueryEscape(state))
				if reqErr == nil {
					resp.Body.Close()
				}
			}()
			return nil
		},
	})
	var pe *ProtocolError
	if !errors.As(err, &pe) || pe.Code != "access_denied" {
		t.Fatalf("expected access_denied ProtocolError, got %v", err)
	}

	// 3. Access-token 401 under post-check write failure falls back to removing
	//    session.json so the rejected access token is never reused, without
	//    falsely claiming revocation. Pre-check write failure stops before /v1/models.
	service := evalTempServiceDir(t)
	storeDir := filepath.Join(service, "siwc")
	regPath := filepath.Join(service, "registration.json")
	if err := os.WriteFile(regPath, []byte(fmt.Sprintf(`{"hostId":%q,"clientId":%q,"subject":%q}`, sp.hostID, sp.clientID, sp.subject)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Registration: regPath,
		StoreDir:     storeDir,
		Authorize:    sp.browserCallback(t, false),
		client:       sp.newClient(nil),
	}
	if _, err := cfg.Action(t.Context(), "enroll"); err != nil {
		t.Fatal(err)
	}
	sp.mu.Lock()
	sp.modelsMode = "401"
	sp.seenAccessTokens = nil
	sp.mu.Unlock()
	// 3a. Failing write #1 (pre-check safety state) stops before dispatching /v1/models.
	failPreCheckCfg := cfg
	failPreCheckCfg.Authorize = nil
	failPreCheckCfg.hooks = &storeHooks{
		beforeWrite: func(call int, _ []byte) error {
			if call == 1 {
				return errors.New("simulated ENOSPC before models check")
			}
			return nil
		},
	}
	if tok, err := failPreCheckCfg.Action(t.Context(), "access"); tok != "" || !errors.Is(err, ErrRotationStorage) || errors.Is(err, ErrRevocationConfirmed) {
		t.Fatalf("expected ErrRotationStorage on pre-check write failure, got tok=%q err=%v", tok, err)
	}
	sp.mu.Lock()
	if len(sp.seenAccessTokens) != 0 {
		sp.mu.Unlock()
		t.Fatalf("/v1/models was called despite pre-check persistence failure: %v", sp.seenAccessTokens)
	}
	sp.mu.Unlock()

	// 3b. Allowing write #1 (access_check_in_progress) then failing post-401 writes
	//     falls back to removing session.json without claiming confirmed revocation.
	failStripCfg := cfg
	failStripCfg.Authorize = nil
	failStripCfg.hooks = &storeHooks{
		beforeWrite: func(call int, _ []byte) error {
			if call >= 2 {
				return errors.New("simulated ENOSPC")
			}
			return nil
		},
	}
	if tok, err := failStripCfg.Action(t.Context(), "access"); tok != "" || !errors.Is(err, ErrSessionInvalid) || errors.Is(err, ErrRevocationConfirmed) {
		t.Fatalf("expected ErrSessionInvalid without confirmed revocation, got tok=%q err=%v", tok, err)
	}
	// Fallback remove wiped session.json so the rejected token cannot be reused by any process.
	if _, statErr := os.Lstat(filepath.Join(storeDir, "session.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected fallback remove to delete session.json, got %v", statErr)
	}
	sp.mu.Lock()
	sp.modelsMode = ""
	sp.seenAccessTokens = nil
	sp.mu.Unlock()
	recoverCfg := cfg
	recoverCfg.Authorize = nil
	if tok, err := recoverCfg.Action(t.Context(), "access"); tok != "" || !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("expected ErrSessionMissing after fallback removal, got tok=%q err=%v", tok, err)
	}
	sp.mu.Lock()
	if len(sp.seenAccessTokens) != 0 {
		sp.mu.Unlock()
		t.Fatalf("rejected access token was reused: %v", sp.seenAccessTokens)
	}
	sp.mu.Unlock()
}

func TestListModelsAndCatalogDiagnostics(t *testing.T) {
	service := evalTempServiceDir(t)
	now := time.Now().UTC()
	sp := newSyntheticProvider(t, "oaiapp_models_diag", "acct-models-diag")
	regPath := filepath.Join(service, "registration.json")
	if err := os.WriteFile(regPath, []byte(fmt.Sprintf(`{"hostId":%q,"clientId":%q,"subject":%q}`, sp.hostID, sp.clientID, sp.subject)), 0o600); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(service, "siwc")

	cfg := Config{
		Registration: regPath,
		StoreDir:     storeDir,
		Model:        "gpt-6.2-sol",
		Authorize:    sp.browserCallback(t, false),
		client:       sp.newClient(func() time.Time { return now }),
	}

	// Unenrolled store fails closed with ErrSessionMissing.
	if _, err := cfg.ListModels(t.Context()); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("expected ErrSessionMissing before enrollment, got %v", err)
	}

	// Enroll session.
	if _, err := cfg.Action(t.Context(), "enroll"); err != nil {
		t.Fatalf("enroll failed: %v", err)
	}

	readStatus := func() SessionRecord {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(storeDir, "session.json"))
		if err != nil {
			t.Fatal(err)
		}
		var rec SessionRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	// 1. ListModels returns listed models (slug + display_name) in server order,
	//    filters hidden entries, preserves connected state, and does not refresh.
	sp.mu.Lock()
	sp.modelsHandler = func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"models": []map[string]any{
				{"slug": "hidden-internal", "display_name": "Hidden", "visibility": "hide"},
				{"slug": "gpt-6.2-sol", "display_name": "GPT-6.2 Sol", "visibility": "list"},
				{"slug": "custom-model-2026", "display_name": "Custom 2026", "visibility": "list"},
			},
		})
	}
	sp.mu.Unlock()

	models, err := cfg.ListModels(t.Context())
	if err != nil {
		t.Fatalf("ListModels failed: %v", err)
	}
	wantModels := []Model{
		{Slug: "gpt-6.2-sol", DisplayName: "GPT-6.2 Sol"},
		{Slug: "custom-model-2026", DisplayName: "Custom 2026"},
	}
	if len(models) != len(wantModels) || models[0] != wantModels[0] || models[1] != wantModels[1] {
		t.Fatalf("unexpected models: got %+v want %+v", models, wantModels)
	}
	if rec := readStatus(); rec.Status != StatusConnected || rec.Credentials == nil || rec.Credentials.AccessToken == "" {
		t.Fatalf("expected connected record restored after ListModels, got %+v", rec)
	}

	// 2. Explicit configured model is honored consistently (custom model passes;
	//    unavailable model fails closed without silently substituting listed models).
	customCfg := cfg
	customCfg.Model = "custom-model-2026"
	if tok, err := customCfg.Action(t.Context(), "access"); err != nil || tok == "" {
		t.Fatalf("expected custom configured model to pass eligibility, got tok=%q err=%v", tok, err)
	}

	missingCfg := cfg
	missingCfg.Model = "gpt-6.1-sol"
	if tok, err := missingCfg.Action(t.Context(), "access"); tok != "" || !errors.Is(err, ErrEligibility) || !errors.Is(err, ErrModelNotAvailable) {
		t.Fatalf("expected missing model to fail closed with ErrEligibility+ErrModelNotAvailable, got tok=%q err=%v", tok, err)
	} else {
		var mce *ModelCatalogError
		if !errors.As(err, &mce) || mce.Kind != ModelCatalogKindMissingModel || mce.Model != "gpt-6.1-sol" || mce.ListedCount != 2 {
			t.Fatalf("unexpected ModelCatalogError for missing model: %+v (%v)", mce, err)
		}
		if rec := readStatus(); rec.Status != StatusConnected {
			t.Fatalf("expected connected session preserved on missing model, got %q", rec.Status)
		}
	}

	// Hidden model with matching slug must NOT satisfy eligibility.
	hiddenCfg := cfg
	hiddenCfg.Model = "hidden-internal"
	if tok, err := hiddenCfg.Action(t.Context(), "access"); tok != "" || !errors.Is(err, ErrModelNotAvailable) {
		t.Fatalf("expected hidden model to fail closed with ErrModelNotAvailable, got tok=%q err=%v", tok, err)
	}

	// 3. Provider HTTP failure (503 with X-Request-Id and secret canary in message):
	//    distinct ErrModelCatalogHTTP, restores connected session, leaks no body/token.
	const secretCanary = "synthetic-raw-body-secret-canary"
	sp.mu.Lock()
	sp.modelsHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-Id", "req_synth_503")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"code":    "service_unavailable",
				"message": secretCanary,
			},
		})
	}
	sp.mu.Unlock()

	recBefore := readStatus()
	for _, call := range []struct {
		name string
		fn   func() error
	}{
		{"ListModels", func() error { _, err := cfg.ListModels(t.Context()); return err }},
		{"Action(access)", func() error { _, err := cfg.Action(t.Context(), "access"); return err }},
	} {
		err := call.fn()
		if !errors.Is(err, ErrModelCatalogHTTP) {
			t.Fatalf("%s: expected ErrModelCatalogHTTP, got %v", call.name, err)
		}
		if call.name == "Action(access)" && !errors.Is(err, ErrEligibility) {
			t.Fatalf("%s: expected ErrEligibility wrapper, got %v", call.name, err)
		}
		var mce *ModelCatalogError
		if !errors.As(err, &mce) || mce.Kind != ModelCatalogKindHTTPFailure || mce.Status != http.StatusServiceUnavailable || mce.RequestID != "req_synth_503" {
			t.Fatalf("%s: unexpected ModelCatalogError: %+v (%v)", call.name, mce, err)
		}
		if strings.Contains(err.Error(), secretCanary) || strings.Contains(err.Error(), recBefore.Credentials.AccessToken) || strings.Contains(err.Error(), recBefore.Credentials.RefreshToken) {
			t.Fatalf("%s: diagnostic leaked secret or raw response: %v", call.name, err)
		}
		if rec := readStatus(); rec.Status != StatusConnected {
			t.Fatalf("%s: expected connected record restored after definitive HTTP 503, got %q", call.name, rec.Status)
		}
	}

	// 4. Malformed catalog cases distinguishing oversized response, invalid JSON,
	//    missing models array, invalid field type, invalid slug, and invalid display
	//    name with response byte counts and zero leakage of body/secrets/account IDs.
	malformedCases := []struct {
		name           string
		body           string
		chunked        bool
		wantReason     string
		wantBytes      int64
		wantTruncated  bool
		wantBytesLabel string
	}{
		{
			name:           "invalid JSON",
			body:           "<html>not json " + secretCanary + "</html>",
			wantReason:     ModelCatalogReasonInvalidJSON,
			wantBytes:      int64(len("<html>not json " + secretCanary + "</html>")),
			wantBytesLabel: fmt.Sprintf("%d bytes", len("<html>not json "+secretCanary+"</html>")),
		},
		{
			name:           "empty body invalid JSON",
			body:           "",
			wantReason:     ModelCatalogReasonInvalidJSON,
			wantBytes:      0,
			wantBytesLabel: "0 bytes",
		},
		{
			name:           "missing models key",
			body:           `{"data":[{"id":"gpt-6.2-sol"}],"secret":"` + secretCanary + `"}`,
			wantReason:     ModelCatalogReasonMissingModelsArray,
			wantBytes:      int64(len(`{"data":[{"id":"gpt-6.2-sol"}],"secret":"` + secretCanary + `"}`)),
			wantBytesLabel: fmt.Sprintf("%d bytes", len(`{"data":[{"id":"gpt-6.2-sol"}],"secret":"`+secretCanary+`"}`)),
		},
		{
			name:           "null models",
			body:           `{"models":null}`,
			wantReason:     ModelCatalogReasonMissingModelsArray,
			wantBytes:      int64(len(`{"models":null}`)),
			wantBytesLabel: fmt.Sprintf("%d bytes", len(`{"models":null}`)),
		},
		{
			name:           "non-array models",
			body:           `{"models":{"slug":"gpt-6.2-sol"}}`,
			wantReason:     ModelCatalogReasonMissingModelsArray,
			wantBytes:      int64(len(`{"models":{"slug":"gpt-6.2-sol"}}`)),
			wantBytesLabel: fmt.Sprintf("%d bytes", len(`{"models":{"slug":"gpt-6.2-sol"}}`)),
		},
		{
			name:           "top-level array",
			body:           `[{"slug":"gpt-6.2-sol","display_name":"Sol","visibility":"list"}]`,
			wantReason:     ModelCatalogReasonMissingModelsArray,
			wantBytes:      int64(len(`[{"slug":"gpt-6.2-sol","display_name":"Sol","visibility":"list"}]`)),
			wantBytesLabel: fmt.Sprintf("%d bytes", len(`[{"slug":"gpt-6.2-sol","display_name":"Sol","visibility":"list"}]`)),
		},
		{
			name:           "visible non-string slug",
			body:           `{"models":[{"slug":123,"display_name":"Bad","visibility":"list"}]}`,
			wantReason:     ModelCatalogReasonInvalidFieldType,
			wantBytes:      int64(len(`{"models":[{"slug":123,"display_name":"Bad","visibility":"list"}]}`)),
			wantBytesLabel: fmt.Sprintf("%d bytes", len(`{"models":[{"slug":123,"display_name":"Bad","visibility":"list"}]}`)),
		},
		{
			name:           "visible null display_name",
			body:           `{"models":[{"slug":"gpt-6.2-sol","display_name":null,"visibility":"list"}]}`,
			wantReason:     ModelCatalogReasonInvalidFieldType,
			wantBytes:      int64(len(`{"models":[{"slug":"gpt-6.2-sol","display_name":null,"visibility":"list"}]}`)),
			wantBytesLabel: fmt.Sprintf("%d bytes", len(`{"models":[{"slug":"gpt-6.2-sol","display_name":null,"visibility":"list"}]}`)),
		},
		{
			name:           "visible blank slug",
			body:           `{"models":[{"slug":"   ","display_name":"Bad","visibility":"list"}]}`,
			wantReason:     ModelCatalogReasonInvalidSlug,
			wantBytes:      int64(len(`{"models":[{"slug":"   ","display_name":"Bad","visibility":"list"}]}`)),
			wantBytesLabel: fmt.Sprintf("%d bytes", len(`{"models":[{"slug":"   ","display_name":"Bad","visibility":"list"}]}`)),
		},
		{
			name:           "visible overlong slug",
			body:           `{"models":[{"slug":"` + strings.Repeat("s", 201) + `","display_name":"Bad","visibility":"list"}]}`,
			wantReason:     ModelCatalogReasonInvalidSlug,
			wantBytes:      int64(len(`{"models":[{"slug":"` + strings.Repeat("s", 201) + `","display_name":"Bad","visibility":"list"}]}`)),
			wantBytesLabel: fmt.Sprintf("%d bytes", len(`{"models":[{"slug":"`+strings.Repeat("s", 201)+`","display_name":"Bad","visibility":"list"}]}`)),
		},
		{
			name:           "visible blank display_name",
			body:           `{"models":[{"slug":"gpt-6.2-sol","display_name":" \t ","visibility":"list"}]}`,
			wantReason:     ModelCatalogReasonInvalidDisplayName,
			wantBytes:      int64(len(`{"models":[{"slug":"gpt-6.2-sol","display_name":" \t ","visibility":"list"}]}`)),
			wantBytesLabel: fmt.Sprintf("%d bytes", len(`{"models":[{"slug":"gpt-6.2-sol","display_name":" \t ","visibility":"list"}]}`)),
		},
		{
			name:           "visible missing display_name",
			body:           `{"models":[{"slug":"gpt-6.2-sol","visibility":"list"}]}`,
			wantReason:     ModelCatalogReasonInvalidDisplayName,
			wantBytes:      int64(len(`{"models":[{"slug":"gpt-6.2-sol","visibility":"list"}]}`)),
			wantBytesLabel: fmt.Sprintf("%d bytes", len(`{"models":[{"slug":"gpt-6.2-sol","visibility":"list"}]}`)),
		},
		{
			name:           "oversized 200 body with content-length",
			body:           `{"models":[],"pad":"` + strings.Repeat("a", maxModelCatalogBody+64) + `"}`,
			wantReason:     ModelCatalogReasonOversizedResponse,
			wantBytes:      int64(len(`{"models":[],"pad":"` + strings.Repeat("a", maxModelCatalogBody+64) + `"}`)),
			wantBytesLabel: fmt.Sprintf("%d bytes", len(`{"models":[],"pad":"`+strings.Repeat("a", maxModelCatalogBody+64)+`"}`)),
		},
		{
			name:           "oversized 200 chunked body",
			body:           `{"models":[],"pad":"` + strings.Repeat("a", maxModelCatalogBody+64) + `"}`,
			chunked:        true,
			wantReason:     ModelCatalogReasonOversizedResponse,
			wantBytes:      maxModelCatalogBody,
			wantTruncated:  true,
			wantBytesLabel: fmt.Sprintf(">%d bytes", maxModelCatalogBody),
		},
	}
	for _, mc := range malformedCases {
		t.Run("malformed_"+mc.name, func(t *testing.T) {
			sp.mu.Lock()
			sp.modelsHandler = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Request-Id", "req_synth_malformed")
				if mc.chunked {
					w.WriteHeader(http.StatusOK)
					if flusher, ok := w.(http.Flusher); ok {
						flusher.Flush()
					}
					_, _ = w.Write([]byte(mc.body))
					return
				}
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(mc.body)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(mc.body))
			}
			sp.mu.Unlock()

			recBeforeCase := readStatus()
			for _, err := range []error{
				func() error { _, e := cfg.ListModels(t.Context()); return e }(),
				func() error { _, e := cfg.Action(t.Context(), "access"); return e }(),
			} {
				if !errors.Is(err, ErrModelCatalogMalformed) {
					t.Fatalf("expected ErrModelCatalogMalformed, got %v", err)
				}
				var mce *ModelCatalogError
				if !errors.As(err, &mce) || mce.Kind != ModelCatalogKindMalformed || mce.Status != http.StatusOK ||
					mce.Reason != mc.wantReason || !mce.HasResponseBytes ||
					mce.ResponseBytes != mc.wantBytes || mce.ResponseTruncated != mc.wantTruncated {
					t.Fatalf("unexpected ModelCatalogError: got %+v (%v); want reason=%q bytes=%d truncated=%v",
						mce, err, mc.wantReason, mc.wantBytes, mc.wantTruncated)
				}
				msg := err.Error()
				if !strings.Contains(msg, mc.wantReason) || !strings.Contains(msg, mc.wantBytesLabel) || !strings.Contains(msg, "req_synth_malformed") {
					t.Fatalf("diagnostic missing reason/bytes/request_id: %q", msg)
				}
				for _, forbidden := range []string{
					secretCanary,
					recBeforeCase.Credentials.AccessToken,
					recBeforeCase.Credentials.RefreshToken,
					"Bearer ",
					"Authorization",
					sp.subject,
					"owner@example.invalid",
				} {
					if strings.Contains(msg, forbidden) {
						t.Fatalf("malformed diagnostic leaked %q: %v", forbidden, err)
					}
				}
				if rec := readStatus(); rec.Status != StatusConnected {
					t.Fatalf("expected connected record restored on malformed 200 catalog, got %q", rec.Status)
				}
			}
		})
	}

	// 5. Network failure (dropped connection): returns ErrModelCatalogNetwork and
	//    leaves access_check_in_progress on disk so the next ListModels refreshes cleanly.
	sp.mu.Lock()
	sp.modelsHandler = nil
	sp.modelsMode = "lost-response"
	refreshesBefore := sp.refreshCount
	sp.mu.Unlock()

	if _, err := cfg.ListModels(t.Context()); !errors.Is(err, ErrModelCatalogNetwork) {
		t.Fatalf("expected ErrModelCatalogNetwork on dropped response, got %v", err)
	} else {
		var mce *ModelCatalogError
		if !errors.As(err, &mce) || mce.Kind != ModelCatalogKindNetwork {
			t.Fatalf("unexpected ModelCatalogError for network failure: %+v (%v)", mce, err)
		}
	}
	if rec := readStatus(); rec.Status != StatusAccessCheckInProgress {
		t.Fatalf("expected access_check_in_progress after ambiguous network failure, got %q", rec.Status)
	}

	// Recovery via ListModels automatically runs durable refresh rotation.
	sp.mu.Lock()
	sp.modelsMode = ""
	sp.mu.Unlock()
	models, err = cfg.ListModels(t.Context())
	if err != nil || len(models) != 1 || models[0].Slug != DefaultModel {
		t.Fatalf("expected ListModels recovery after network failure, got models=%+v err=%v", models, err)
	}
	sp.mu.Lock()
	if sp.refreshCount != refreshesBefore+1 {
		sp.mu.Unlock()
		t.Fatalf("expected 1 recovery refresh, got %d (before=%d)", sp.refreshCount, refreshesBefore)
	}
	sp.mu.Unlock()

	// 6. ListModels handles HTTP 401 rejection safely: strips access token, never reuses it,
	//    and subsequent ListModels refreshes cleanly.
	rejectedTok := readStatus().Credentials.AccessToken
	sp.mu.Lock()
	sp.modelsMode = "401"
	sp.seenAccessTokens = nil
	sp.mu.Unlock()
	if _, err := cfg.ListModels(t.Context()); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid on 401, got %v", err)
	}
	sp.mu.Lock()
	sp.modelsMode = ""
	sp.seenAccessTokens = nil
	sp.mu.Unlock()
	if models, err := cfg.ListModels(t.Context()); err != nil || len(models) != 1 {
		t.Fatalf("expected ListModels to recover after 401 via refresh, got models=%+v err=%v", models, err)
	}
	sp.mu.Lock()
	for _, seen := range sp.seenAccessTokens {
		if seen == rejectedTok {
			sp.mu.Unlock()
			t.Fatal("ListModels reused previously rejected 401 access token")
		}
	}
	sp.mu.Unlock()
}

func TestModelCatalogCompatibilityRegressions(t *testing.T) {
	service := evalTempServiceDir(t)
	now := time.Now().UTC()
	sp := newSyntheticProvider(t, "oaiapp_models_compat", "acct-models-compat")
	regPath := filepath.Join(service, "registration.json")
	if err := os.WriteFile(regPath, []byte(fmt.Sprintf(`{"hostId":%q,"clientId":%q,"subject":%q}`, sp.hostID, sp.clientID, sp.subject)), 0o600); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(service, "siwc")
	cfg := Config{
		Registration: regPath,
		StoreDir:     storeDir,
		Model:        "gpt-6.2-sol",
		Authorize:    sp.browserCallback(t, false),
		client:       sp.newClient(func() time.Time { return now }),
	}
	if _, err := cfg.Action(t.Context(), "enroll"); err != nil {
		t.Fatalf("enroll failed: %v", err)
	}

	// 1. Large realistic catalog (>256 KiB, <4 MiB) containing irrelevant top-level
	//    and per-model metadata, non-object elements, hidden entries with unexpected
	//    field types, and reference-compatible slugs/display names parses cleanly.
	longInstructions := strings.Repeat("You are a helpful coding assistant. ", 600) // ~21.6 KiB per entry
	unicodeDisplayName := strings.Repeat("—", 100)                                  // 300 UTF-8 bytes, 100 UTF-16 code units
	entries := []any{
		// Non-object elements in models array must be ignored (matching !isObject(model)).
		nil,
		42,
		"non-object-entry",
		[]string{"unexpected"},
		true,
		// Hidden entries with unexpected field types must be ignored before field validation.
		map[string]any{
			"visibility":   "hide",
			"slug":         12345,
			"display_name": map[string]any{"en": "Hidden Object Name"},
			"capabilities": []any{"tools", map[string]any{"vision": true}},
		},
		map[string]any{
			"visibility":   nil,
			"slug":         nil,
			"display_name": []string{"array-name"},
		},
		map[string]any{
			"visibility":   999,
			"slug":         "",
			"display_name": false,
		},
		map[string]any{
			"slug":         "missing-visibility-entry",
			"display_name": 123,
		},
		// Listed entry with rich irrelevant metadata.
		map[string]any{
			"slug":                       "gpt-6.2-sol",
			"display_name":               "GPT-6.2 Sol",
			"visibility":                 "list",
			"description":                "Primary coding model",
			"default_reasoning_level":    "medium",
			"supported_reasoning_levels": []map[string]any{{"effort": "low", "description": "Fast"}, {"effort": "high", "description": "Thorough"}},
			"context_window":             272000,
			"base_instructions":          longInstructions,
			"experimental_flags":         map[string]any{"nested": []any{1, true, nil, "ok"}},
		},
		// Listed entry accepted by models.ts (non-strict slug punctuation/spaces,
		// tab in display name, Unicode > 200 UTF-8 bytes but <= 200 UTF-16 units).
		map[string]any{
			"slug":         "gpt-5.4+preview (2026)",
			"display_name": "GPT-5.4+\tPreview",
			"visibility":   "list",
		},
		map[string]any{
			"slug":         "gpt-unicode-name",
			"display_name": unicodeDisplayName,
			"visibility":   "list",
		},
	}
	// Pad with realistic hidden models so total payload comfortably exceeds maxProtocolBody (256 KiB).
	for i := 0; i < 16; i++ {
		entries = append(entries, map[string]any{
			"slug":              fmt.Sprintf("internal-hidden-%02d", i),
			"display_name":      map[string]any{"internal_id": i},
			"visibility":        "hide",
			"base_instructions": longInstructions,
			"metadata":          map[string]any{"priority": i, "tags": []string{"internal", "canary"}},
		})
	}
	largePayload, err := json.Marshal(map[string]any{
		"etag":           "v2-large-catalog",
		"client_version": "0.169.0",
		"categories":     []map[string]any{{"id": "coding", "order": 1}},
		"models":         entries,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(largePayload) <= maxProtocolBody || len(largePayload) >= maxModelCatalogBody {
		t.Fatalf("expected realistic large fixture between %d and %d bytes, got %d", maxProtocolBody, maxModelCatalogBody, len(largePayload))
	}

	sp.mu.Lock()
	sp.modelsHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(largePayload)
	}
	sp.mu.Unlock()

	models, err := cfg.ListModels(t.Context())
	if err != nil {
		t.Fatalf("ListModels rejected valid large realistic catalog (%d bytes): %v", len(largePayload), err)
	}
	want := []Model{
		{Slug: "gpt-6.2-sol", DisplayName: "GPT-6.2 Sol"},
		{Slug: "gpt-5.4+preview (2026)", DisplayName: "GPT-5.4+\tPreview"},
		{Slug: "gpt-unicode-name", DisplayName: unicodeDisplayName},
	}
	if len(models) != len(want) {
		t.Fatalf("got %d models %+v, want %d %+v", len(models), models, len(want), want)
	}
	for i := range want {
		if models[i] != want[i] {
			t.Fatalf("model[%d] = %+v, want %+v", i, models[i], want[i])
		}
	}

	// Eligibility succeeds for safe configured model present in large catalog.
	if tok, err := cfg.Action(t.Context(), "access"); err != nil || tok == "" {
		t.Fatalf("Action(access) failed on large realistic catalog: tok=%q err=%v", tok, err)
	}

	// Outbound model configuration validation remains strict and rejects unsafe slugs
	// even if listed in the catalog.
	unsafeCfg := cfg
	unsafeCfg.Model = "gpt-5.4+preview (2026)"
	if err := ValidateModelSlug(unsafeCfg.Model); err == nil {
		t.Fatalf("ValidateModelSlug unexpectedly accepted unsafe outbound slug %q", unsafeCfg.Model)
	}
	if tok, err := unsafeCfg.Action(t.Context(), "access"); tok != "" || !errors.Is(err, ErrEligibility) {
		t.Fatalf("expected outbound unsafe model config to fail closed, got tok=%q err=%v", tok, err)
	}

	// 2. Malformed visible entry after valid hidden entries fails with the exact reason
	//    and byte count while preserving hidden-entry tolerance.
	mixedBad := `{"meta":{"ignored":true},"models":[{"visibility":"hide","slug":123,"display_name":false},{"visibility":"list","slug":"gpt-6.2-sol","display_name":["not-a-string"]}]}`
	sp.mu.Lock()
	sp.modelsHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(mixedBad))
	}
	sp.mu.Unlock()

	_, err = cfg.ListModels(t.Context())
	var mce *ModelCatalogError
	if !errors.Is(err, ErrModelCatalogMalformed) || !errors.As(err, &mce) ||
		mce.Reason != ModelCatalogReasonInvalidFieldType ||
		!mce.HasResponseBytes || mce.ResponseBytes != int64(len(mixedBad)) || mce.ResponseTruncated {
		t.Fatalf("expected invalid_field_type with %d bytes, got mce=%+v err=%v", len(mixedBad), mce, err)
	}

	// 3. Existing authentication response limit (maxProtocolBody = 256 KiB) is preserved.
	oversizedDiscovery := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"issuer":"` + DefaultIssuer + `","pad":"` + strings.Repeat("x", maxProtocolBody+64) + `"}`))
	}))
	defer oversizedDiscovery.Close()
	discURL, _ := url.Parse(oversizedDiscovery.URL)
	base := newProtocolHTTPClient(5 * time.Second)
	baseTr := base.Transport
	base.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		cloned.URL.Scheme = "http"
		cloned.URL.Host = discURL.Host
		cloned.Host = discURL.Host
		return baseTr.RoundTrip(cloned)
	})
	authClient := &Client{issuer: DefaultIssuer, resource: DefaultResource, httpClient: base}
	if _, err := authClient.Discover(t.Context()); err == nil || !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("expected Discover to preserve 256 KiB maxProtocolBody limit, got %v", err)
	}
}

func TestLongRunningRepeatedRefreshRotationsWithEarliestRefresh(t *testing.T) {
	serviceDir := evalTempServiceDir(t)
	regPath := filepath.Join(serviceDir, "registration.json")
	storeDir := filepath.Join(serviceDir, "siwc")
	if err := os.WriteFile(regPath, []byte(`{"hostId":"urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c","clientId":"oaiapp_longrun","subject":"acct-longrun"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	sp := newSyntheticProvider(t, "oaiapp_longrun", "acct-longrun")
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	sp.mu.Lock()
	sp.activeRefresh["rt-initial"] = true
	sp.customRefreshExpiresS = 3600 // each refresh issues a 60m access token
	sp.mu.Unlock()

	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	earliestMs := now.Add(8 * time.Minute).UnixMilli()
	initial := SessionRecord{
		Version:  1,
		ClientID: "oaiapp_longrun",
		Subject:  "acct-longrun",
		Status:   StatusConnected,
		Scopes:   strings.Fields(RequestedScopes),
		SavedAt:  now.Format(time.RFC3339Nano),
		Credentials: &StoredCredentials{
			AccessToken:       "at-initial",
			RefreshToken:      "rt-initial",
			ExpiresAt:         now.Add(10 * time.Minute).UnixMilli(),
			EarliestRefreshAt: json.RawMessage(fmt.Sprintf("%d", earliestMs/1000)),
		},
	}
	raw, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storeDir, "session.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		Registration: regPath,
		StoreDir:     storeDir,
		Model:        DefaultModel,
		client:       sp.newClient(nowFn),
	}

	// 1. At T+7m (3m left <= minimumAccessLifetime 4m, before earliest_refresh_at T+8m):
	// SIWC respects earliest_refresh_at and returns ErrRenewalNotReady without refreshing.
	now = now.Add(7 * time.Minute)
	if _, err := cfg.Action(t.Context(), "access"); !errors.Is(err, ErrRenewalNotReady) {
		t.Fatalf("expected ErrRenewalNotReady before earliest_refresh_at, got %v", err)
	}

	// 2. At T+8m30s (past earliest_refresh_at): durable refresh rotation #1 succeeds.
	now = now.Add(90 * time.Second)
	tok1, err := cfg.Action(t.Context(), "access")
	if err != nil || tok1 == "" || tok1 == "at-initial" {
		t.Fatalf("first durable rotation failed: tok=%q err=%v", tok1, err)
	}

	// 3. At T+66m (over an hour later, 2m30s left on tok1): durable refresh rotation #2 succeeds.
	now = now.Add(57*time.Minute + 30*time.Second)
	tok2, err := cfg.Action(t.Context(), "access")
	if err != nil || tok2 == "" || tok2 == tok1 {
		t.Fatalf("second durable rotation failed: tok=%q err=%v", tok2, err)
	}

	// 4. At T+124m, provider rejects refresh with invalid_grant: durably records reauth_required.
	sp.mu.Lock()
	sp.refreshMode = "invalid_grant"
	sp.mu.Unlock()
	now = now.Add(58 * time.Minute)
	if _, err := cfg.Action(t.Context(), "access"); !errors.Is(err, ErrRenewalFailed) {
		t.Fatalf("expected ErrRenewalFailed on invalid_grant, got %v", err)
	}
	persisted, err := os.ReadFile(filepath.Join(storeDir, "session.json"))
	if err != nil {
		t.Fatal(err)
	}
	var finalRec SessionRecord
	if err := json.Unmarshal(persisted, &finalRec); err != nil {
		t.Fatal(err)
	}
	if finalRec.Status != StatusReauthRequired || finalRec.Reason != reasonCredentialRejected || finalRec.Credentials != nil {
		t.Fatalf("expected durable tokenless reauth_required after invalid_grant, got %+v", finalRec)
	}
}
