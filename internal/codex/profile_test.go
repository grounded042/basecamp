package codex

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLiveHostProfile(t *testing.T) {
	if os.Getenv("BASECAMP_CODEX_HOST_CHECK") != "1" {
		t.Skip("set BASECAMP_CODEX_HOST_CHECK=1 to exercise macOS sandbox and Codex")
	}
	home, err := os.MkdirTemp("/private/tmp", "bc-profile-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var deniedHits atomic.Int32
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deniedHits.Add(1)
		fmt.Fprint(w, "separate reachable origin")
	}))
	defer denied.Close()
	allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, denied.URL, http.StatusTemporaryRedirect)
			return
		}
		fmt.Fprint(w, "allowed origin")
	}))
	defer allowed.Close()
	policy := sandboxPolicy(home, strings.TrimPrefix(allowed.URL, "http://"))
	curl := func(sandbox bool, url string) ([]byte, error) {
		program := "/usr/bin/curl"
		args := []string{"--silent", "--show-error", "--noproxy", "*", "--location", "--max-time", "3", url}
		if sandbox {
			program, args = "/usr/bin/sandbox-exec", append([]string{"-p", policy, program}, args...)
		}
		return hostCommand(exec.CommandContext(ctx, program, args...), home, "").CombinedOutput()
	}
	if out, err := curl(false, denied.URL); err != nil || string(out) != "separate reachable origin" {
		t.Fatalf("denied-origin positive control failed: %v %s", err, out)
	}
	if out, err := curl(true, allowed.URL); err != nil || string(out) != "allowed origin" {
		t.Fatalf("sandboxed positive control failed: %v %s", err, out)
	}
	if out, err := curl(true, allowed.URL+"/redirect"); err == nil || deniedHits.Load() != 1 {
		t.Fatalf("redirect reached an unapproved origin: %v %s", err, out)
	}

	const shell = "/bin/bash"
	run := func(script string) error {
		return hostCommand(exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", sandbox(home, shell),
			shell, "-c", script), home, "").Run()
	}
	if err := run("exit 0"); err != nil {
		t.Fatalf("permitted executable failed under the strict host profile: %v", err)
	}
	if err := exec.CommandContext(ctx, "/usr/bin/true").Run(); err != nil {
		t.Fatalf("second executable positive control failed: %v", err)
	}
	if err := run("exec /usr/bin/true"); err == nil {
		t.Fatal("strict host profile allowed execution of another binary")
	}

	path := executable(t, "codex")
	if err := checkVersion(ctx, path, home, false); err != nil {
		t.Fatal(err)
	}
	addr := strings.TrimPrefix(allowed.URL, "http://")
	if err := writeProfile(home, addr, addr, "synthetic-capability"); err != nil {
		t.Fatal(err)
	}
	app, err := startRPC(ctx, hostCommand(exec.Command("/usr/bin/sandbox-exec", "-p", policy,
		path, "app-server", "--listen", "stdio://"), home, "synthetic-model"))
	if err != nil {
		t.Fatal(err)
	}
	defer app.close()
	if err := initialize(ctx, app); err != nil {
		t.Fatal(err)
	}
	var status struct {
		Status string `json:"status"`
	}
	if err := app.call(ctx, "environment/status", map[string]string{"environmentId": "local"}, &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != "unknown" {
		t.Fatalf("unexpected local environment status %q", status.Status)
	}
	if err := app.call(ctx, "fs/readFile", map[string]string{"path": "/etc/hosts"}, nil); err == nil {
		t.Fatal("app-server allowed a raw host file read")
	}
}
