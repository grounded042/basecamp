package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
)

const (
	githubOrigin     = "https://api.github.com"
	githubAPIVersion = "2026-03-10"
	maxResponse      = 2 << 20
	tokenReposPath   = "/installation/repositories?per_page=2"
	tokenRevokePath  = "/installation/token"
)

type githubAPI struct {
	client *http.Client
}

func newGitHubAPI() githubAPI {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return githubAPI{client: &http.Client{
		Transport: syntheticTransportFromEnv(transport),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

type githubStatus struct {
	method, path string
	code         int
}

func (e githubStatus) Error() string {
	return fmt.Sprintf("GitHub %s %s returned HTTP %d", e.method, e.path, e.code)
}

// No usable acknowledgment was received. A write may have reached GitHub.
type githubUncertain struct{ error }

func (e githubUncertain) Unwrap() error { return e.error }

func (g githubAPI) call(ctx context.Context, method, path, token string, expected int, input, output any) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	var body io.Reader
	var length int64
	if file, ok := input.(*os.File); ok {
		info, err := file.Stat()
		if err != nil {
			return err
		}
		body, length = file, info.Size()
	} else {
		control, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		ctx = control
	}
	if input != nil && body == nil {
		data, err := json.Marshal(input)
		if err != nil {
			return errors.New("could not encode GitHub request")
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, githubOrigin+path, body)
	if err != nil {
		return errors.New("invalid GitHub request")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
		req.GetBody = nil
		if length > 0 {
			req.ContentLength = length
		}
	}
	resp, err := g.client.Do(req)
	if err != nil {
		execution.Detail(ctx, "GitHub "+method+" "+path, err.Error(), token)
		if cause := context.Cause(ctx); cause != nil {
			return githubUncertain{fmt.Errorf("GitHub %s %s failed: %w", method, path, cause)}
		}
		return githubUncertain{fmt.Errorf("GitHub %s %s transport failed", method, path)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != expected {
		var failure struct {
			Message string `json:"message"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&failure) == nil {
			execution.Detail(ctx, "GitHub "+method+" "+path, failure.Message, token)
		}
		return githubStatus{method, path, resp.StatusCode}
	}
	if output == nil {
		return nil
	}
	if acknowledgment, ok := output.(*treeAck); ok {
		return acknowledgment.read(resp.Body)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse || json.Unmarshal(data, output) != nil {
		return githubUncertain{fmt.Errorf("GitHub %s %s returned an unreadable response", method, path)}
	}
	return nil
}

type treeAck struct{ SHA string }

func (a *treeAck) read(body io.Reader) error {
	d := json.NewDecoder(body)
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		return errors.New("invalid GitHub tree response")
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return err
		}
		if key == "sha" {
			if a.SHA != "" {
				return errors.New("duplicate GitHub tree hash")
			}
			if err := d.Decode(&a.SHA); err != nil {
				return err
			}
			continue
		}
		// GitHub may echo every tree entry. Walk the response without
		// allocating or imposing a limit on the complete tree.
		depth := 0
		for {
			token, err := d.Token()
			if err != nil {
				return err
			}
			switch token {
			case json.Delim('{'), json.Delim('['):
				depth++
			case json.Delim('}'), json.Delim(']'):
				depth--
			}
			if depth == 0 {
				break
			}
		}
	}
	if _, err := d.Token(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected data after the GitHub tree response")
	}
	return nil
}

func (g githubAPI) verifyTokenRevocation(ctx context.Context, token string) error {
	for delay := 100 * time.Millisecond; ; delay = min(2*delay, time.Second) {
		err := g.call(ctx, http.MethodGet, tokenReposPath, token, http.StatusUnauthorized, nil, nil)
		if err == nil {
			return ctx.Err()
		}
		var status githubStatus
		if !errors.As(err, &status) || status.code != http.StatusOK {
			return err
		}

		// An HTTP 200 after DELETE means invalidation is still unconfirmed.
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
	}
}

func appJWT(ctx context.Context, r Request, now time.Time) (string, error) {
	return SignAppJWT(ctx, r.AppID, r.KeyDir, now)
}

func minimalPermissions(perms map[string]string) bool {
	return len(perms) == 3 && perms["metadata"] == "read" &&
		perms["contents"] == "write" && perms["pull_requests"] == "write"
}

func (g githubAPI) verifyApp(ctx context.Context, appID, installationID int64, repo, jwt string) error {
	var app struct {
		ID          int64             `json:"id"`
		Permissions map[string]string `json:"permissions"`
	}
	if err := g.call(ctx, http.MethodGet, "/app", jwt, 200, nil, &app); err != nil {
		return err
	}
	if app.ID != appID || !minimalPermissions(app.Permissions) {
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
	if installation.ID != installationID || installation.AppID != appID ||
		installation.RepositorySelection != "selected" || installation.SuspendedAt != nil ||
		!minimalPermissions(installation.Permissions) {
		return errors.New("GitHub installation is not an active, repository-selected installation of the reviewed App")
	}
	return nil
}

func (g githubAPI) installationToken(ctx context.Context, installationID, repositoryID int64, repository, jwt string, sourceRead bool) (string, RepositoryIdentity, error) {
	input := struct {
		RepositoryIDs []int64           `json:"repository_ids,omitempty"`
		Repositories  []string          `json:"repositories,omitempty"`
		Permissions   map[string]string `json:"permissions"`
	}{Permissions: map[string]string{"contents": "write", "pull_requests": "write"}}
	if sourceRead {
		input.Permissions = map[string]string{"contents": "read"}
	}
	if repositoryID > 0 {
		input.RepositoryIDs = []int64{repositoryID}
	} else if repositoryID == 0 && sourceRead {
		// Enrollment knows the repository name but not its ID. verifyApp has
		// already checked the installation for this owner/repository.
		_, name, _ := strings.Cut(repository, "/")
		input.Repositories = []string{name}
	} else {
		return "", RepositoryIdentity{}, errors.New("expected a positive GitHub repository ID")
	}
	var grant struct {
		Token       string            `json:"token"`
		ExpiresAt   time.Time         `json:"expires_at"`
		Permissions map[string]string `json:"permissions"`
	}
	endpoint := fmt.Sprintf("/app/installations/%d/access_tokens", installationID)
	if err := g.call(ctx, http.MethodPost, endpoint, jwt, 201, input, &grant); err != nil {
		return grant.Token, RepositoryIdentity{}, err
	}
	now := time.Now()
	permissionsOK := minimalPermissions(grant.Permissions)
	if sourceRead {
		permissionsOK = len(grant.Permissions) == 2 && grant.Permissions["metadata"] == "read" && grant.Permissions["contents"] == "read"
	}
	if grant.Token == "" || !permissionsOK ||
		!grant.ExpiresAt.After(now) || grant.ExpiresAt.After(now.Add(61*time.Minute)) {
		return grant.Token, RepositoryIdentity{}, errors.New("GitHub did not return a short-lived token with the requested permissions")
	}
	var repositories struct {
		Count int                  `json:"total_count"`
		List  []RepositoryIdentity `json:"repositories"`
	}
	if err := g.call(ctx, http.MethodGet, tokenReposPath, grant.Token, 200, nil, &repositories); err != nil {
		return grant.Token, RepositoryIdentity{}, err
	}
	if repositories.Count == 1 && len(repositories.List) == 1 {
		identity := repositories.List[0]
		if (repositoryID > 0 && identity.ID == repositoryID && identity.FullName == repository) ||
			(repositoryID == 0 && identity.ID > 0 && repositoryPattern.MatchString(identity.FullName) && strings.EqualFold(identity.FullName, repository)) {
			return grant.Token, identity, nil
		}
	}
	return grant.Token, RepositoryIdentity{}, errors.New("GitHub installation token is not scoped to exactly the reviewed repository")
}

// RepositoryIdentity is the GitHub identity recorded in a standing grant.
type RepositoryIdentity struct {
	ID            int64  `json:"id"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
}

func (g githubAPI) verifyRepository(ctx context.Context, repoPath, token, repository string, repositoryID int64, publishBranch string) (RepositoryIdentity, error) {
	var meta RepositoryIdentity
	if err := g.call(ctx, http.MethodGet, repoPath, token, http.StatusOK, nil, &meta); err != nil {
		return RepositoryIdentity{}, err
	}
	if meta.ID != repositoryID || meta.FullName != repository {
		return RepositoryIdentity{}, errors.New("GitHub repository identity does not match the trusted assignment")
	}
	if err := ValidateBranchName(meta.DefaultBranch); err != nil {
		return RepositoryIdentity{}, errors.New("GitHub returned an invalid repository default branch")
	}
	if publishBranch != "" && meta.DefaultBranch == publishBranch {
		return RepositoryIdentity{}, errors.New("refusing to publish to the repository's current default branch")
	}
	return meta, nil
}
