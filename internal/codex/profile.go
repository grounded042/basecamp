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

	"github.com/grounded042/basecamp/internal/execution"
)

const version = "codex-cli 0.169.0"

func writeProfile(home, modelAddr, execAddr, token string) error {
	config := profileConfig(modelName, providerName) + fmt.Sprintf(`

[model_providers.basecamp-fixture]
name = "Basecamp synthetic fixture"
base_url = %q
env_key = %q
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
supports_websockets = false
requires_openai_auth = false
`, "http://"+modelAddr+"/v1", providerEnv)
	return writeConfig(home, config, execAddr, token, modelCatalog)
}

func profileConfig(model, provider string) string {
	return fmt.Sprintf(`model = %q
model_provider = %q
cli_auth_credentials_store = "file"
mcp_oauth_credentials_store = "file"
approval_policy = "never"
sandbox_mode = "workspace-write"
check_for_update_on_startup = false
web_search = "disabled"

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
enable_request_compression = false
multi_agent = false
multi_agent_v2 = false
fast_mode = false
`, model, provider)
}

func writeConfig(home, config, execAddr, token, catalog string) error {
	if catalog != "" {
		path := filepath.Join(home, "models.json")
		if err := os.WriteFile(path, []byte(catalog), 0o600); err != nil {
			return err
		}
		config = fmt.Sprintf("model_catalog_json = %q\n", path) + config
	}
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
		"config.toml": config, "environments.toml": environments,
	} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func sandboxPolicy(home string, destinations ...string) string {
	return sandbox(home, "", destinations...)
}

func sandbox(home, binary string, destinations ...string) string {
	var policy strings.Builder
	policy.WriteString("(version 1)(allow default)(deny network*)(deny file-write*)")
	fmt.Fprintf(&policy, "(allow file-write* (subpath %s) (literal \"/dev/null\"))", strconv.Quote(home))
	if binary != "" {
		policy.WriteString("(deny file-read*)")
		// Apple's loader opens an fd to / and uses the OS cryptex for dyld.
		fmt.Fprintf(&policy, `(allow file-read* (subpath %s) (literal %s)
 (subpath "/System/Library") (subpath "/usr/lib")
 (subpath "/System/Cryptexes/OS/System/Library/dyld")
 (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld")
 (literal "/private/etc/codex/requirements.toml")
 (literal "/private/etc/codex/config.toml")
 (literal "/private/etc/codex/managed_config.toml")
 (literal "/") (literal "/dev/null") (literal "/dev/urandom"))`, strconv.Quote(home), strconv.Quote(binary))
		policy.WriteString(`(allow file-read-metadata (literal "/private/etc") (literal "/private/etc/codex"))
(allow file-read* (literal "/etc") (literal "/private/etc/static"))`)
		static, _ := filepath.EvalSymlinks("/private/etc/static")
		for _, name := range []string{"config.toml", "requirements.toml", "managed_config.toml"} {
			// nix-darwin installs the system config as symlinks into the store.
			if strings.HasPrefix(static, "/nix/store/") {
				fmt.Fprintf(&policy, "(allow file-read* (literal %s))", strconv.Quote(filepath.Join(static, "codex", name)))
			}
			target, err := filepath.EvalSymlinks(filepath.Join("/private/etc/codex", name))
			if err == nil && strings.HasPrefix(target, "/nix/store/") {
				fmt.Fprintf(&policy, "(allow file-read* (literal %s))", strconv.Quote(target))
			}
		}
		for _, path := range []string{home, binary} {
			for dir := filepath.Dir(path); dir != "/"; dir = filepath.Dir(dir) {
				fmt.Fprintf(&policy, "(allow file-read-metadata (literal %s))", strconv.Quote(dir))
			}
		}
		fmt.Fprintf(&policy, "(deny process-exec)(allow process-exec (literal %s))", strconv.Quote(binary))
	}
	for _, destination := range destinations {
		fmt.Fprintf(&policy, "(allow network-outbound (remote ip %s))", strconv.Quote(strings.Replace(destination, "127.0.0.1:", "localhost:", 1)))
	}
	return policy.String()
}

func hostCommand(cmd *exec.Cmd, home, key string) *exec.Cmd {
	cmd.Dir = home
	cmd.Env = []string{
		"HOME=" + home, "CODEX_HOME=" + home, "TMPDIR=" + home,
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
	}
	if key != "" {
		cmd.Env = append(cmd.Env, providerEnv+"="+key)
	}
	return cmd
}

func checkVersion(ctx context.Context, path, home string, strict bool) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var binary string
	if strict {
		binary = path
	}
	cmd := hostCommand(exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", sandbox(home, binary), path, "--version"), home, "")
	stderr := execution.DiagnosticWriter(ctx, "Codex version stderr")
	defer stderr.Close()
	cmd.Stderr = stderr
	data, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("check isolated Codex version: %w", err)
	}
	if strings.TrimSpace(string(data)) != version {
		execution.Detail(ctx, "Codex version", string(data))
		return errors.New("adapter requires reviewed Codex 0.169.0")
	}
	return nil
}

func bundledCatalog(ctx context.Context, path, home string) ([]byte, error) {
	cmd := hostCommand(exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", sandbox(home, path),
		path, "debug", "models", "--bundled"), home, "")
	log := execution.DiagnosticWriter(ctx, "Codex bundled catalog")
	defer log.Close()
	cmd.Stderr = log
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("read Codex bundled model metadata: %w", err)
	}
	return out, nil
}
