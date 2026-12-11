package publish

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/gitinput"
)

// FetchSource fetches the assigned branch into a new, empty host directory.
// It returns the verified commit only after the read token has been revoked.
// A legacy mirror may be considered only after an authorized Git fetch fails
// and its token is confirmed revoked.
func FetchSource(ctx context.Context, dir string, r Request) (commit string, allowMirror bool, err error) {
	return newGitHubAPI().fetchSource(ctx, dir, r, func(ctx context.Context, dir, remote, ref, token string) error {
		return sourceFetchCommand(ctx, dir, remote, ref, token).Run()
	})
}

func (g githubAPI) fetchSource(ctx context.Context, dir string, r Request,
	fetch func(ctx context.Context, dir, remote, ref, token string) error,
) (commit string, allowMirror bool, err error) {
	if err := ValidateTarget(r); err != nil {
		return "", false, err
	}
	if r.TargetBranch == "" || !filepath.IsAbs(r.KeyDir) {
		return "", false, errors.New("source acquisition requires a target branch and absolute GitHub App key store path")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		return "", false, errors.New("source acquisition requires an empty disposable repository directory")
	}
	if err := gitinput.Command(ctx, "/usr/bin/git", dir, "init", "--bare", "--quiet", "--template=").Run(); err != nil {
		return "", false, fmt.Errorf("initialize disposable source repository: %w", errors.Join(err, context.Cause(ctx)))
	}

	// Keep remote bodies out of diagnostics, including during token cleanup.
	ctx = execution.WithDiagnostics(ctx, nil, nil)
	token, _, revoke, err := g.authenticateScoped(ctx, r, r.Repository, r.RepositoryID, true)
	if revoke != nil {
		defer func() {
			if cleanupErr := errors.Join(revoke(), context.Cause(ctx)); cleanupErr != nil {
				commit, allowMirror, err = "", false, errors.Join(err, cleanupErr)
			}
		}()
	}
	if err != nil {
		return "", false, err
	}
	repo := "/repos/" + r.Repository
	if _, err := g.verifyRepository(ctx, repo, token, r.Repository, r.RepositoryID, ""); err != nil {
		return "", false, err
	}
	head, err := g.targetBranchHead(ctx, repo, token, r.TargetBranch)
	if err != nil {
		return "", false, err
	}
	if err := fetch(ctx, dir, "https://github.com/"+r.Repository+".git", "refs/heads/"+r.TargetBranch, token); err != nil {
		// Git and the server can echo request data. Keep their output and
		// error details out of job logs.
		return "", true, errors.New("could not fetch the approved GitHub branch over HTTPS")
	}
	out, err := gitinput.Command(ctx, "/usr/bin/git", dir, "rev-parse", "--verify", "FETCH_HEAD^{object}").Output()
	if err != nil || strings.TrimSpace(string(out)) != head {
		return "", false, errors.New("fetched Git commit does not match the authenticated GitHub branch head")
	}
	return head, false, nil
}

func sourceFetchCommand(ctx context.Context, dir, remote, ref, token string) *exec.Cmd {
	cmd := gitinput.Command(ctx, "/usr/bin/git", dir,
		"-c", "http.followRedirects=false", "-c", "credential.helper=", "-c", "fetch.fsckObjects=true",
		"fetch", "--depth=1", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance",
		"--", remote, ref)
	// GitHub accepts installation tokens as the Basic password. Scope the
	// header to the repository URL and pass it only to the Git process tree.
	// Git's command environment is an allowlist; no trace or proxy settings
	// can be inherited. Git output is discarded.
	auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	cmd.Env = append(cmd.Env, "GIT_ALLOW_PROTOCOL=https",
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http."+remote+".extraHeader",
		"GIT_CONFIG_VALUE_0=Authorization: Basic "+auth)
	// Stop Git's HTTPS helper as well as the parent before revoking the token.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	return cmd
}
