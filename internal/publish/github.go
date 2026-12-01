package publish

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

const (
	githubOrigin     = "https://api.github.com"
	githubAPIVersion = "2026-03-10"
	maxResponse      = 2 << 20
	tokenReposPath   = "/installation/repositories?per_page=2"
)

type githubAPI struct {
	client *http.Client
}

func newGitHubAPI() githubAPI {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = 15 * time.Second
	return githubAPI{client: &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: 30 * time.Second,
	}}
}

type githubStatus struct {
	method, path string
	code         int
}

func (e githubStatus) Error() string {
	return fmt.Sprintf("GitHub %s %s returned HTTP %d", e.method, e.path, e.code)
}

func (g githubAPI) call(ctx context.Context, method, path, token string, expected int, input, output any) error {
	_, err := g.callWithHeaders(ctx, method, path, token, expected, input, output)
	return err
}

func (g githubAPI) callWithHeaders(ctx context.Context, method, path, token string, expected int, input, output any) (http.Header, error) {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return nil, errors.New("could not encode GitHub request")
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, githubOrigin+path, body)
	if err != nil {
		return nil, errors.New("invalid GitHub request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
		req.GetBody = nil
	}
	resp, err := g.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("GitHub %s %s failed", method, path)
	}
	defer resp.Body.Close()
	if resp.StatusCode != expected {
		return nil, githubStatus{method, path, resp.StatusCode}
	}
	if output == nil {
		return resp.Header, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse || json.Unmarshal(data, output) != nil {
		return nil, fmt.Errorf("GitHub %s %s returned an unreadable response", method, path)
	}
	return resp.Header, nil
}

func appKey(path string) (*rsa.PrivateKey, error) {
	data, err := readRegular(path, 16<<10, true)
	if err != nil {
		return nil, errors.New("GitHub App key must be a private regular file of at most 16 KiB")
	}
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one GitHub App RSA private key in PEM format")
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = parsed.(*rsa.PrivateKey)
	}
	if err != nil || key == nil || key.N.BitLen() < 2048 {
		return nil, errors.New("expected a valid GitHub App RSA private key")
	}
	return key, nil
}

func appJWT(r Request, now time.Time) (string, error) {
	const header = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9" // RS256 JWT
	claims := struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{strconv.FormatInt(r.AppID, 10), now.Add(-time.Minute).Unix(), now.Add(8 * time.Minute).Unix()}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", errors.New("could not encode GitHub App identity")
	}
	encoded := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(encoded))
	var signature []byte
	if r.Keychain != "" {
		signature, err = signWithKeychain(r.Keychain, sum)
	} else {
		key, err := appKey(r.KeyFile)
		if err != nil {
			return "", err
		}
		signature, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			return "", errors.New("could not sign GitHub App identity")
		}
	}
	if err != nil {
		return "", err
	}
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func minimalPermissions(perms map[string]string) bool {
	return len(perms) == 3 && perms["metadata"] == "read" &&
		perms["contents"] == "write" && perms["pull_requests"] == "write"
}

func (g githubAPI) verifyApp(ctx context.Context, r Request, repo, jwt string) error {
	var app struct {
		ID          int64             `json:"id"`
		Permissions map[string]string `json:"permissions"`
	}
	if err := g.call(ctx, http.MethodGet, "/app", jwt, 200, nil, &app); err != nil {
		return err
	}
	if app.ID != r.AppID || !minimalPermissions(app.Permissions) {
		return errors.New("GitHub App identity or permission set does not match")
	}
	var installation struct {
		ID                  int64             `json:"id"`
		AppID               int64             `json:"app_id"`
		RepositorySelection string            `json:"repository_selection"`
		Permissions         map[string]string `json:"permissions"`
		SuspendedAt         *time.Time        `json:"suspended_at"`
	}
	if err := g.call(ctx, http.MethodGet, repo+"/installation", jwt, 200, nil, &installation); err != nil {
		return err
	}
	if installation.ID != r.InstallationID || installation.AppID != r.AppID ||
		installation.RepositorySelection != "selected" || installation.SuspendedAt != nil ||
		!minimalPermissions(installation.Permissions) {
		return errors.New("GitHub installation is not an active, repository-selected installation of the reviewed App")
	}
	return nil
}

func (g githubAPI) installationToken(ctx context.Context, r Request, jwt string) (string, error) {
	input := struct {
		Repositories []int64           `json:"repository_ids"`
		Permissions  map[string]string `json:"permissions"`
	}{[]int64{r.RepositoryID}, map[string]string{"contents": "write", "pull_requests": "write"}}
	var grant struct {
		Token       string            `json:"token"`
		ExpiresAt   time.Time         `json:"expires_at"`
		Permissions map[string]string `json:"permissions"`
	}
	endpoint := fmt.Sprintf("/app/installations/%d/access_tokens", r.InstallationID)
	if err := g.call(ctx, http.MethodPost, endpoint, jwt, 201, input, &grant); err != nil {
		return grant.Token, err
	}
	now := time.Now()
	if grant.Token == "" || !minimalPermissions(grant.Permissions) ||
		!grant.ExpiresAt.After(now) || grant.ExpiresAt.After(now.Add(61*time.Minute)) {
		return grant.Token, errors.New("GitHub did not return a short-lived token with the requested permissions")
	}
	var repositories struct {
		Count int `json:"total_count"`
		List  []struct {
			ID   int64  `json:"id"`
			Name string `json:"full_name"`
		} `json:"repositories"`
	}
	if err := g.call(ctx, http.MethodGet, tokenReposPath, grant.Token, 200, nil, &repositories); err != nil {
		return grant.Token, err
	}
	if repositories.Count != 1 || len(repositories.List) != 1 || repositories.List[0].ID != r.RepositoryID ||
		repositories.List[0].Name != r.Repository {
		return grant.Token, errors.New("GitHub installation token is not scoped to exactly the reviewed repository")
	}
	return grant.Token, nil
}
