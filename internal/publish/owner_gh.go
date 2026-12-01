package publish

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func readOwnerRuleset(ctx context.Context, executable, path string, out any) error {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) || !filepath.IsAbs(executable) {
		return errors.New("owner ruleset lookup requires an absolute gh path and home directory")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "api", "--hostname", "github.com", "--method", "GET",
		"--header", "X-GitHub-Api-Version: "+githubAPIVersion, strings.TrimPrefix(path, "/"))
	cmd.Dir = "/"
	cmd.WaitDelay = time.Second
	// gh loads its own login. Pass neither token overrides nor the publisher's environment.
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "GH_PROMPT_DISABLED=1",
		"GH_NO_UPDATE_NOTIFIER=1", "GH_TELEMETRY=false"}
	output := boundedOutput{remaining: maxResponse}
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("owner ruleset lookup failed; check that the selected gh is signed in")
	}
	if err := json.Unmarshal(output.buffer.Bytes(), out); err != nil {
		return errors.New("owner ruleset lookup returned an unreadable response")
	}
	return nil
}
