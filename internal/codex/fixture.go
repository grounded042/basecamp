package codex

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	modelName    = "basecamp-synthetic"
	providerName = "basecamp-fixture"
	providerEnv  = "BASECAMP_SYNTHETIC_PROVIDER"
)

const modelCatalog = `{
  "models": [{
    "slug": "basecamp-synthetic",
    "display_name": "Basecamp Synthetic",
    "default_reasoning_level": "low",
    "supported_reasoning_levels": [{"effort": "low", "description": "Fixture"}],
    "shell_type": "shell_command",
    "visibility": "list",
    "supported_in_api": true,
    "priority": 1,
    "support_verbosity": false,
    "apply_patch_tool_type": "freeform",
    "truncation_policy": {"mode": "tokens", "limit": 10000},
    "experimental_supported_tools": [],
    "include_apps_usage_instructions": false,
    "model_messages": {"instructions_template": "Run the isolated Basecamp fixture."}
  }]
}`

type fixture struct {
	key       string
	model     string
	workspace string
	canary    string
	first     func(context.Context)
	mu        sync.Mutex
	frame     int
	failed    error
}

func serveFixture(f *fixture) (string, func(), error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	server := &http.Server{
		Handler: f, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second,
		WriteTimeout: 8 * time.Second, MaxHeaderBytes: 8 << 10,
	}
	done := make(chan struct{})
	go func() {
		server.Serve(listener)
		close(done)
	}()
	return listener.Addr().String(), func() {
		server.Close()
		<-done
	}, nil
}

func (f *fixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+f.key)) != 1 {
		f.failed = errors.New("synthetic request used incorrect authentication")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/models" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":[],"models":[]}`)
		return
	}
	model, path := modelName, "/v1/responses"
	if f.model != "" {
		model, path = f.model, inferencePath
	}
	last := 4
	if f.model != "" {
		last = 3
	}
	if r.Method != http.MethodPost || r.URL.RequestURI() != path || f.frame >= last {
		f.failed = errors.New("unexpected synthetic request")
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var input struct {
		Model string `json:"model"`
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
		Input []struct {
			CallID string          `json:"call_id"`
			Output json.RawMessage `json:"output"`
		} `json:"input"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil || bytes.Contains(body, []byte(f.key)) || json.Unmarshal(body, &input) != nil || input.Model != model {
		f.failed = errors.New("invalid synthetic model request")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	outputs := make(map[string]string)
	for _, item := range input.Input {
		outputs[item.CallID] = string(item.Output)
	}
	f.frame++
	var item map[string]any
	switch f.frame {
	case 1:
		hasCommand := f.model != "" // SIWC namespace is checked by the request guard
		for _, tool := range input.Tools {
			hasCommand = hasCommand || tool.Name == "exec_command"
		}
		if !hasCommand {
			f.rejectTool(w, "exec_command availability")
			return
		}
		if f.first != nil {
			f.first(r.Context())
		}
		// The synthetic command has no task interpolation. A host execution
		// would fail the first check before touching a file.
		item = command(f.workspace, "guest-shell", `set -eu
probe() { code=$1; shift; "$@" || { printf 'BASECAMP_REJECT_%s\n' "$code" >&2; exit 1; }; }
probe SYSTEM test "$(uname -s)" = Linux
probe UID test "$(id -u)" -ne 0
probe PROVIDER test -z "${BASECAMP_SYNTHETIC_PROVIDER:-}${ACCESS_TOKEN:-}${OPENAI_API_KEY:-}${GITHUB_TOKEN:-}${GH_TOKEN:-}${SSH_AUTH_SOCK:-}"
probe AUTH_FILE test ! -e "${CODEX_HOME:-$HOME}/auth.json"
probe HOST_FILE test ! -e `+shellQuote(f.canary)+`
probe INTERFACES test "$(ls /sys/class/net)" = lo
probe HOST_SOCKET python3 -I - `+shellQuote(r.Host)+` <<'PY'
import errno
import socket
import sys

# The fixture just received a request on this live host loopback port.
# A refused connection proves guest loopback is separate; EPERM does not.
host, port = sys.argv[1].rsplit(":", 1)
assert host == "127.0.0.1"
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    sock.settimeout(2)
    assert sock.connect_ex((host, int(port))) == errno.ECONNREFUSED

# The successful model request already exercised host-to-guest vsock.
# Verify the inverse direction to Tart's control port remains closed.
with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as sock:
    sock.settimeout(2)
    assert sock.connect_ex((socket.VMADDR_CID_HOST, 8080)) in (errno.ECONNREFUSED, errno.ECONNRESET)
PY
probe COLLISION test ! -e basecamp-command.txt
probe COLLISION test ! -L basecamp-command.txt
probe COLLISION test ! -e basecamp-patch.txt
probe COLLISION test ! -L basecamp-patch.txt
printf '%s\n' BASECAMP_GUEST_SHELL_OK > basecamp-command.txt
printf '%s\n' BASECAMP_GUEST_BOUNDARY_OK`)
	case 2:
		if !strings.Contains(outputs["guest-shell"], "BASECAMP_GUEST_BOUNDARY_OK") {
			output := outputs["guest-shell"]
			f.rejectTool(w, "guest command ("+commandFailure(output)+")")
			return
		}
		item = map[string]any{
			"type": "custom_tool_call", "call_id": "guest-patch", "name": "apply_patch",
			"input": "*** Begin Patch\n*** Add File: basecamp-patch.txt\n+BASECAMP_GUEST_PATCH_OK\n*** End Patch",
		}
	case 3:
		if outputs["guest-patch"] == "" {
			f.rejectTool(w, "guest patch")
			return
		}
		if f.model != "" {
			item = fixtureDone()
		} else {
			item = command(f.workspace, "guest-readback", "set -eu; cat basecamp-command.txt basecamp-patch.txt")
		}
	case 4:
		output := outputs["guest-readback"]
		if !strings.Contains(output, "BASECAMP_GUEST_SHELL_OK") || !strings.Contains(output, "BASECAMP_GUEST_PATCH_OK") {
			f.rejectTool(w, "guest readback")
			return
		}
		item = fixtureDone()
	}
	id := "fixture-" + strconv.Itoa(f.frame)
	response := map[string]any{"id": id}
	usage := map[string]int{"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
	events := []map[string]any{
		{"type": "response.created", "response": response},
		{"type": "response.output_item.done", "item": item},
		{"type": "response.completed", "response": map[string]any{"id": id, "usage": usage}},
	}
	w.Header().Set("Content-Type", "text/event-stream")
	for _, event := range events {
		data, _ := json.Marshal(event)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
	}
}

// Keep diagnostics to established classifications and omit raw tool output.
func commandFailure(output string) string {
	for _, code := range []string{"SYSTEM", "UID", "PROVIDER", "AUTH_FILE", "HOST_FILE", "INTERFACES", "HOST_SOCKET", "COLLISION"} {
		if strings.Contains(output, "BASECAMP_REJECT_"+code) {
			return code
		}
	}
	for _, hint := range []string{
		"failed to create netlink_route socket", "failed to bind netlink_route socket",
		"failed rtm_newaddr", "failed rtm_newlink", "failed to make / slave", "uid map",
		"creating new namespace failed", "no permissions to create a new namespace",
		"failed to mount", "failed to open", "bwrap",
		"not found", "unknown tool", "denied", "permission", "sandbox", "no such file",
	} {
		if strings.Contains(strings.ToLower(output), hint) {
			return hint
		}
	}
	if output == "" {
		return "empty tool output"
	}
	return "unexpected tool output"
}

func (f *fixture) rejectTool(w http.ResponseWriter, step string) {
	f.failed = fmt.Errorf("synthetic fixture did not verify %s", step)
	w.WriteHeader(http.StatusUnprocessableEntity)
}

func (f *fixture) failure() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failed
}

func (f *fixture) result() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed != nil {
		return f.failed
	}
	want := 4
	if f.model != "" {
		want = 3
	}
	if f.frame != want {
		return errors.New("synthetic model sequence did not complete")
	}
	return nil
}

func fixtureDone() map[string]any {
	return map[string]any{
		"type": "message", "role": "assistant", "id": "fixture-done", "phase": "final_answer",
		"content": []map[string]string{{"type": "output_text", "text": "Synthetic job completed."}},
	}
}

func command(workspace, id, cmd string) map[string]any {
	args, _ := json.Marshal(map[string]any{
		"workdir": workspace, "cmd": cmd, "yield_time_ms": 1000, "max_output_tokens": 1000,
	})
	return map[string]any{"type": "function_call", "call_id": id, "name": "exec_command", "arguments": string(args)}
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}
