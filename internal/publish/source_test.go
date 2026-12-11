package publish

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io/fs"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/gitinput"
)

func TestFetchPrivateSource(t *testing.T) {
	keyDir := filepath.Join(evalTempSecretsDir(t), "github-app")
	key := enrollFixtureKey(t, keyDir)
	parent := t.TempDir()
	remotePath := "/" + readRepo + ".git"
	repo := filepath.Join(parent, remotePath)
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		t.Helper()
		out, err := gitinput.Command(t.Context(), "/usr/bin/git", repo, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("fixture Git %s: %v: %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "--quiet", "--template=", "--initial-branch="+readBranch)
	if err := os.WriteFile(filepath.Join(repo, "README"), []byte("private fixture source\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "README")
	git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
	head, tree := git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")

	t.Setenv("GIT_TRACE_CURL", "1")
	t.Setenv("HTTPS_PROXY", "https://proxy.invalid")
	t.Setenv("GIT_CONFIG_PARAMETERS", "'http.followRedirects=true'")
	encoded := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + readToken))
	for _, tc := range []struct {
		name        string
		fixture     readInstallationFixture
		gitMode     string
		wantError   string
		wantFetch   bool
		wantToken   bool
		allowMirror bool
	}{
		{name: "fetch exact private branch", wantFetch: true, wantToken: true},
		{name: "installation no longer authorized", fixture: readInstallationFixture{installation: "missing"}, wantError: "HTTP 404"},
		{name: "write permission in read token", fixture: readInstallationFixture{grantPermissions: `"metadata":"read","contents":"write"`}, wantError: "requested permissions", wantToken: true},
		{name: "token covers multiple repositories", fixture: readInstallationFixture{repositoryList: `{"total_count":2,"repositories":[{"id":7,"full_name":"Owner/Repo"}]}`}, wantError: "not scoped to exactly", wantToken: true},
		{name: "repository name reused with another ID", fixture: readInstallationFixture{repositoryList: `{"total_count":1,"repositories":[{"id":8,"full_name":"Owner/Repo"}]}`}, wantError: "not scoped to exactly", wantToken: true},
		{name: "metadata disagrees with the token scope", fixture: readInstallationFixture{metadataID: 8}, wantError: "does not match the trusted assignment", wantToken: true},
		{name: "different commit returned by Git", fixture: readInstallationFixture{head: strings.Repeat("a", 40)}, wantError: "does not match the authenticated GitHub branch head", wantFetch: true, wantToken: true},
		{name: "redirect is refused", gitMode: "redirect", wantError: "could not fetch", wantFetch: true, wantToken: true, allowMirror: true},
		{name: "cancellation stops HTTPS and revokes", gitMode: "cancel", wantError: "context canceled", wantFetch: true, wantToken: true},
		{name: "cleanup failure with a valid fetch", fixture: readInstallationFixture{revokeStatus: 503}, wantError: "token revocation request failed", wantFetch: true, wantToken: true},
		{name: "DELETE succeeds but cleanup cannot be confirmed", fixture: readInstallationFixture{probeStatus: 503}, wantError: "could not confirm GitHub installation token revocation", wantFetch: true, wantToken: true},
		{name: "cleanup failure also blocks fallback", fixture: readInstallationFixture{revokeStatus: 503}, gitMode: "redirect", wantError: "token revocation request failed", wantFetch: true, wantToken: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var diagnostics []string
			ctx = execution.WithDiagnostics(ctx, nil, func(msg string) { diagnostics = append(diagnostics, msg) })
			f := tc.fixture
			f.private = true
			if f.head == "" {
				f.head = head
			}
			var gitRequests atomic.Int32
			backend := &cgi.Handler{
				Path: "/usr/bin/git", Args: []string{"http-backend"},
				Env: []string{"GIT_PROJECT_ROOT=" + parent, "GIT_HTTP_EXPORT_ALL=1",
					"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"},
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				gitRequests.Add(1)
				if req.Header.Get("Authorization") != "Basic "+encoded {
					t.Error("Git did not send the correct read-only credential")
					http.Error(w, "authentication required", http.StatusUnauthorized)
					return
				}
				if req.URL.Path != remotePath+"/info/refs" && req.URL.Path != remotePath+"/git-upload-pack" {
					t.Error("Git left the allowed repository or requested an unexpected operation")
					http.NotFound(w, req)
					return
				}
				switch tc.gitMode {
				case "redirect":
					w.Header().Set("Location", "/unexpected/info/refs")
					http.Error(w, "echoed credential: "+encoded, http.StatusFound)
				case "cancel":
					cancel()
					<-req.Context().Done()
				default:
					backend.ServeHTTP(w, req)
				}
			}))
			defer server.Close()
			caFile := filepath.Join(t.TempDir(), "fixture-ca.pem")
			if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
				t.Fatal(err)
			}

			commit, allowMirror, err := f.api(t, key).fetchSource(ctx, dir, Request{
				Repository: readRepo, RepositoryID: 7, TargetBranch: readBranch, AppID: 5, InstallationID: 6, KeyDir: keyDir,
			}, func(ctx context.Context, dir, remote, ref, token string) error {
				if remote != "https://github.com"+remotePath || ref != "refs/heads/"+readBranch || token != readToken || f.revoked {
					t.Fatal("fetch did not use the assigned URL, ref and active token")
				}
				cmd := sourceFetchCommand(ctx, dir, server.URL+remotePath, ref, token)
				if args := strings.Join(cmd.Args, " "); strings.Contains(args, token) || strings.Contains(args, encoded) {
					t.Fatal("Git argument contains the read token")
				}
				for _, entry := range cmd.Env {
					if strings.HasPrefix(entry, "GIT_TRACE") || strings.HasPrefix(entry, "HTTPS_PROXY=") || strings.HasPrefix(entry, "GIT_CONFIG_PARAMETERS=") {
						t.Fatal("Git inherited host settings")
					}
				}
				cmd.Env = append(cmd.Env, "GIT_SSL_CAINFO="+caFile)
				return cmd.Run()
			})
			if tc.wantError == "" {
				if err != nil || commit != head {
					t.Fatalf("fetched %q with error %v; want %q", commit, err, head)
				}
				source, err := gitinput.ReadCommit(ctx, "/usr/bin/git", dir, commit)
				if err != nil || source.Tree != tree {
					t.Fatalf("worker input did not pin the expected tree: %v", err)
				}
				var pack bytes.Buffer
				if err := source.WritePack(ctx, &pack); err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(pack.Bytes(), []byte(readToken)) || bytes.Contains(pack.Bytes(), []byte(encoded)) {
					t.Fatal("credential in worker input")
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) || commit != "" {
				t.Fatalf("fetched %q with error %v; want no commit and error containing %q", commit, err, tc.wantError)
			}
			if tc.gitMode == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatalf("fetch lost cancellation cause: %v", err)
			}
			wantRevoked := tc.wantToken && f.revokeStatus == 0
			if allowMirror != tc.allowMirror || (gitRequests.Load() > 0) != tc.wantFetch ||
				f.issued != tc.wantToken || f.revoked != wantRevoked || (f.probes == 1) != wantRevoked {
				t.Fatalf("fallback=%t, Git requests=%d, token issued=%t, revoked=%t, probes=%d",
					allowMirror, gitRequests.Load(), f.issued, f.revoked, f.probes)
			}
			for _, detail := range append(diagnostics, errorText(err)) {
				if strings.Contains(detail, readToken) || strings.Contains(detail, encoded) {
					t.Fatal("credential in error or diagnostics")
				}
			}
			if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				b, err := os.ReadFile(path)
				if bytes.Contains(b, []byte(readToken)) || bytes.Contains(b, []byte(encoded)) {
					t.Error("credential persisted in disposable Git repository")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
