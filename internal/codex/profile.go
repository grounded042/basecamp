package codex

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const version = "codex-cli 0.169.0"

func writeProfile(home, modelAddr, execAddr, token string) error {
	config := fmt.Sprintf(`model = %q
model_provider = %q
cli_auth_credentials_store = "file"
mcp_oauth_credentials_store = "file"
approval_policy = "never"
sandbox_mode = "workspace-write"
check_for_update_on_startup = false
web_search = "disabled"
project_doc_max_bytes = 0
model_catalog_json = %q

[analytics]
enabled = false

[feedback]
enabled = false

[features]
apps = false
plugins = false
hooks = false
code_mode = false
shell_snapshot = false
skill_mcp_dependency_install = false

[model_providers.basecamp-fixture]
name = "Basecamp synthetic fixture"
base_url = %q
env_key = %q
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
supports_websockets = false
requires_openai_auth = false
`, modelName, providerName, filepath.Join(home, "models.json"), "http://"+modelAddr+"/v1", providerEnv)
	environments := fmt.Sprintf(`include_local = false
default = "none"

[[environments]]
id = "worker"
url = %q
auth_bearer_token = %q
connect_timeout_sec = 3
initialize_timeout_sec = 6
`, "ws://"+execAddr, token)
	for name, content := range map[string]string{
		"config.toml": config, "environments.toml": environments, "models.json": modelCatalog,
	} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func sandboxPolicy(home string, destinations ...string) string {
	var policy strings.Builder
	policy.WriteString("(version 1)(allow default)(deny network*)(deny file-write*)")
	fmt.Fprintf(&policy, "(allow file-write* (subpath %s) (literal \"/dev/null\"))", strconv.Quote(home))
	for _, destination := range destinations {
		fmt.Fprintf(&policy, "(allow network-outbound (remote ip %s))", strconv.Quote(strings.Replace(destination, "127.0.0.1:", "localhost:", 1)))
	}
	return policy.String()
}

func hostCommand(cmd *exec.Cmd, home, key string) *exec.Cmd {
	cmd.Dir = home
	cmd.Env = []string{
		"HOME=" + home, "CODEX_HOME=" + home, "TMPDIR=" + home,
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin", providerEnv + "=" + key,
	}
	return cmd
}

func checkVersion(ctx context.Context, path, home string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := hostCommand(exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", sandboxPolicy(home), path, "--version"), home, "")
	data, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("check isolated Codex version: %w", err)
	}
	if strings.TrimSpace(string(data)) != version {
		return errors.New("synthetic adapter requires reviewed Codex 0.169.0")
	}
	return nil
}
