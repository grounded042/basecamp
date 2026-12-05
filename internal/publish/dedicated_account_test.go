package publish

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/secretstore"
)

// TestAppKeyCLIFlowLocal exercises the compiled basecamp CLI end-to-end with
// synthetic RSA keys and a local loopback synthetic GitHub API (zero real
// credentials, zero Keychain, zero operational inference):
// - private stdin pipe & Unix socketpair enrollment
// - rejection of regular-file, /dev/null, and PTY/TTY stdin channels
// - 0700/0600 permissions and zero macOS ACLs
// - RS256 App JWT signing, installation token scoping, ruleset checks, and revocation
// - atomic key replacement and verification that only the new key signs
// - explicit local key removal distinguishing local removal from remote revocation
// - fail-closed app_signing after removal
// - standing policy -policy integration and zero secret leakage.
func TestAppKeyCLIFlowLocal(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "basecamp-publish-synthetic")
	build := exec.Command("go", "build", "-tags", "publishsynthetic", "-o", bin, "../../cmd/basecamp")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build publishsynthetic binary: %v\n%s", err, out)
	}
	runAppKeyCLIFlow(t, appKeyCLIConfig{
		basecampBin: bin,
	})
}

// TestDedicatedAccountAppKeySigning is invoked by
// scripts/verify-github-app-key-dedicated-account.sh for owner-operated live
// UID/GID 5500 verification: dedicated service account enrolls, signs,
// replaces, and removes a synthetic RSA key while ordinary personal-account
// processes are denied read access.
func TestDedicatedAccountAppKeySigning(t *testing.T) {
	if os.Getenv("BASECAMP_VERIFY_DEDICATED_ACCOUNT") != "1" {
		t.Skip("set BASECAMP_VERIFY_DEDICATED_ACCOUNT=1 (via scripts/verify-github-app-key-dedicated-account.sh) to run dedicated-account verification")
	}
	bin := os.Getenv("BASECAMP_SYNTHETIC_BIN")
	user := os.Getenv("BASECAMP_SERVICE_USER")
	home := os.Getenv("BASECAMP_SERVICE_HOME")
	if bin == "" || user == "" || home == "" {
		t.Fatal("BASECAMP_SYNTHETIC_BIN, BASECAMP_SERVICE_USER, and BASECAMP_SERVICE_HOME are required")
	}
	runAppKeyCLIFlow(t, appKeyCLIConfig{
		basecampBin: bin,
		serviceUser: user,
		serviceHome: home,
	})
}

type appKeyCLIConfig struct {
	basecampBin string
	serviceUser string
	serviceHome string
}

func runAppKeyCLIFlow(t *testing.T, cfg appKeyCLIConfig) {
	t.Helper()
	key1, pem1, _ := generateTestRSAKey(t, 2048)
	key2, _, pem2 := generateTestRSAKey(t, 2048)

	const (
		repo        = "/repos/owner/repo"
		instToken   = "synthetic-ghs-installation-token-canary"
		permissions = `"metadata":"read","contents":"write","pull_requests":"write"`
	)

	var (
		mu             sync.Mutex
		activePub      = &key1.PublicKey
		seenJWTs       []string
		minted, revoke int
		revoked        bool
	)

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch r.Method + " " + r.URL.Path {
		case "GET /app":
			if !verifyJWTWithPub(auth, activePub, "5") {
				http.Error(w, "invalid app jwt", http.StatusUnauthorized)
				return
			}
			seenJWTs = append(seenJWTs, auth)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":5,"permissions":{` + permissions + `}}`))
		case "GET " + repo + "/installation":
			if !verifyJWTWithPub(auth, activePub, "5") {
				http.Error(w, "invalid app jwt", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":6,"app_id":5,"repository_selection":"selected","permissions":{` + permissions + `}}`))
		case "POST /app/installations/6/access_tokens":
			if !verifyJWTWithPub(auth, activePub, "5") {
				http.Error(w, "invalid app jwt", http.StatusUnauthorized)
				return
			}
			minted++
			revoked = false
			expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"token":%q,"expires_at":%q,"permissions":{%s}}`, instToken, expires, permissions)
		case "GET /installation/repositories":
			if auth != instToken {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			if revoked {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"total_count":1,"repositories":[{"id":7,"full_name":"owner/repo"}]}`))
		case "GET " + repo + "/rules/branches/main":
			if auth != instToken || revoked {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(effectiveRulesFixture))
		case "GET " + repo + "/rulesets/1":
			if auth != instToken || revoked {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":1,"target":"branch","enforcement":"active","bypass_actors":[]}`))
		case "GET " + repo + "/rulesets/2":
			if auth != instToken || revoked {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":2,"target":"branch","enforcement":"active","bypass_actors":[]}`))
		case "DELETE /installation/token":
			if auth != instToken {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			revoke++
			revoked = true
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "unexpected endpoint", http.StatusNotFound)
		}
	}))
	defer ghServer.Close()

	runAs := func(stdinBytes []byte, envExtra []string, name string, args ...string) (int, string, string) {
		var cmd *exec.Cmd
		if cfg.serviceUser != "" {
			fullArgs := []string{
				"-n", "-u", cfg.serviceUser, "--",
				"/usr/bin/env", "-i",
				"HOME=" + cfg.serviceHome,
				"USER=" + cfg.serviceUser,
				"LOGNAME=" + cfg.serviceUser,
				"SHELL=/usr/bin/false",
				"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
			}
			fullArgs = append(fullArgs, envExtra...)
			fullArgs = append(fullArgs, name)
			fullArgs = append(fullArgs, args...)
			cmd = exec.Command("/usr/bin/sudo", fullArgs...)
		} else {
			cmd = exec.Command(name, args...)
			cmd.Env = append([]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}, envExtra...)
		}
		cmd.Dir = "/"
		if stdinBytes != nil {
			// Passing a non-*os.File io.Reader causes os/exec to wire an anonymous pipe.
			cmd.Stdin = bytes.NewReader(stdinBytes)
		}
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				code = -1
			}
		}
		return code, outBuf.String(), errBuf.String()
	}

	var secretsDir string
	if cfg.serviceUser != "" {
		var b [6]byte
		_, _ = rand.Read(b[:])
		workDir := filepath.Join(cfg.serviceHome, "github-key-verify-"+hex.EncodeToString(b[:]))
		secretsDir = filepath.Join(workDir, "secrets")
		if code, _, stderr := runAs(nil, nil, "/usr/bin/install", "-d", "-m", "0700", workDir, secretsDir); code != 0 {
			t.Fatalf("create service workDir failed (%d): %s", code, stderr)
		}
		t.Cleanup(func() {
			_, _, _ = runAs(nil, nil, "/bin/rm", "-rf", "--", workDir)
			if code, _, _ := runAs(nil, nil, "/bin/test", "-e", workDir); code == 0 {
				t.Errorf("temporary service fixture directory still exists: %s", workDir)
			}
		})
	} else {
		secretsDir = evalTempSecretsDir(t)
	}
	keyDir := filepath.Join(secretsDir, "github-app")
	keyPath := filepath.Join(keyDir, KeyFileName)
	lockPath := filepath.Join(keyDir, KeyLockFileName)

	// Extract a recognizable slice of private key PEM body as a leak canary.
	key1Lines := strings.Split(strings.TrimSpace(string(pem1)), "\n")
	key1Canary := key1Lines[len(key1Lines)/2]
	key2Lines := strings.Split(strings.TrimSpace(string(pem2)), "\n")
	key2Canary := key2Lines[len(key2Lines)/2]

	assertNoLeaks := func(phase, stdout, stderr string) {
		t.Helper()
		mu.Lock()
		jwts := append([]string(nil), seenJWTs...)
		mu.Unlock()
		for _, secret := range append([]string{key1Canary, key2Canary, instToken, "BEGIN RSA PRIVATE KEY", "BEGIN PRIVATE KEY"}, jwts...) {
			if secret != "" && (strings.Contains(stdout, secret) || strings.Contains(stderr, secret)) {
				t.Fatalf("%s leaked sensitive material into output", phase)
			}
		}
	}

	// 1. Local-only negative channel checks: regular file stdin, /dev/null, PTY stdin, and Unix socketpair positive check.
	if cfg.serviceUser == "" {
		regPEM := filepath.Join(t.TempDir(), "direct.pem")
		if err := os.WriteFile(regPEM, pem1, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(regPEM)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(cfg.basecampBin, "app-key", "-dir", keyDir, "enroll")
		cmd.Stdin = f
		out, err := cmd.CombinedOutput()
		_ = f.Close()
		if err == nil || !strings.Contains(string(out), "private stdin pipe or Unix socket") {
			t.Fatalf("expected regular-file stdin rejection, got err=%v out=%s", err, out)
		}

		devNull, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		cmd = exec.Command(cfg.basecampBin, "app-key", "-dir", keyDir, "enroll")
		cmd.Stdin = devNull
		out, err = cmd.CombinedOutput()
		_ = devNull.Close()
		if err == nil || !strings.Contains(string(out), "private stdin pipe or Unix socket") {
			t.Fatalf("expected /dev/null stdin rejection, got err=%v out=%s", err, out)
		}

		if runtime.GOOS == "darwin" {
			cmd = exec.Command("/usr/bin/script", "-q", "/dev/null", cfg.basecampBin, "app-key", "-dir", keyDir, "enroll")
			out, err = cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "private stdin pipe or Unix socket") {
				t.Fatalf("expected PTY stdin rejection, got err=%v out=%s", err, out)
			}
		}

		// Group/world-readable named FIFO must be rejected.
		fifoPath := filepath.Join(t.TempDir(), "world.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(fifoPath, 0o644); err != nil {
			t.Fatal(err)
		}
		fifoFD, err := os.OpenFile(fifoPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		cmd = exec.Command(cfg.basecampBin, "app-key", "-dir", keyDir, "enroll")
		cmd.Stdin = fifoFD
		out, err = cmd.CombinedOutput()
		_ = fifoFD.Close()
		if err == nil || !strings.Contains(string(out), "private stdin pipe or Unix socket") {
			t.Fatalf("expected world-readable FIFO rejection, got err=%v out=%s", err, out)
		}

		// Verify buffered Unix socketpair stdin is accepted (and cleans up for main enroll below).
		sockDir := filepath.Join(secretsDir, "github-app-sock")
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		parentSock := os.NewFile(uintptr(fds[0]), "sock-parent")
		childSock := os.NewFile(uintptr(fds[1]), "sock-child")
		if _, err := parentSock.Write(pem1); err != nil {
			t.Fatal(err)
		}
		_ = parentSock.Close()
		cmd = exec.Command(cfg.basecampBin, "app-key", "-dir", sockDir, "enroll")
		cmd.Stdin = childSock
		out, err = cmd.CombinedOutput()
		_ = childSock.Close()
		if err != nil {
			t.Fatalf("Unix socketpair enroll failed: %v\n%s", err, out)
		}
		assertNoLeaks("socketpair-enroll", string(out), "")
		if _, err := RemoveKey(t.Context(), sockDir); err != nil {
			t.Fatal(err)
		}
	}

	// 2. Enroll key1 over private stdin pipe.
	code, stdout, stderr := runAs(pem1, nil, cfg.basecampBin, "app-key", "-dir", keyDir, "enroll")
	if code != 0 {
		t.Fatalf("app-key enroll failed (%d): stdout=%s stderr=%s", code, stdout, stderr)
	}
	assertNoLeaks("enroll", stdout, stderr)
	if !strings.Contains(stdout, "Enrolled 2048-bit RSA") || !strings.Contains(stdout, "exportable by this service account") {
		t.Fatalf("unexpected enroll output: %s", stdout)
	}

	verifyPermissions := func(phase string) {
		t.Helper()
		if cfg.serviceUser != "" {
			code, out, stderr := runAs(nil, nil, "/usr/bin/stat", "-f", "%Su:%Sg:%Lp", keyDir)
			if code != 0 || strings.TrimSpace(out) != cfg.serviceUser+":"+cfg.serviceUser+":700" {
				t.Fatalf("%s keyDir stat: code=%d out=%q err=%s", phase, code, out, stderr)
			}
			for _, p := range []string{keyPath, lockPath} {
				code, out, stderr = runAs(nil, nil, "/usr/bin/stat", "-f", "%Su:%Sg:%Lp", p)
				if code != 0 || strings.TrimSpace(out) != cfg.serviceUser+":"+cfg.serviceUser+":600" {
					t.Fatalf("%s file stat %s: code=%d out=%q err=%s", phase, p, code, out, stderr)
				}
			}
			for _, p := range []string{keyDir, keyPath, lockPath} {
				code, out, stderr = runAs(nil, nil, "/bin/ls", "-lde", p)
				if code != 0 || strings.Contains(strings.TrimSpace(out), "\n") {
					t.Fatalf("%s unexpected ACL on %s: code=%d out=%q err=%s", phase, p, code, out, stderr)
				}
			}
			code, out, stderr = runAs(nil, nil, "/bin/ls", "-A", keyDir)
			gotEntries := strings.Split(strings.TrimSpace(out), "\n")
			slices.Sort(gotEntries)
			wantEntries := []string{KeyLockFileName, KeyFileName}
			slices.Sort(wantEntries)
			if code != 0 || !slices.Equal(gotEntries, wantEntries) {
				t.Fatalf("%s unexpected keyDir entries: code=%d got=%v err=%s", phase, code, gotEntries, stderr)
			}
			// Ordinary personal-account process MUST be denied reading keyDir and app-key.pem.
			if _, err := os.ReadDir(keyDir); err == nil {
				t.Fatalf("%s ordinary personal process unexpectedly listed %s", phase, keyDir)
			}
			if _, err := os.ReadFile(keyPath); err == nil {
				t.Fatalf("%s ordinary personal process unexpectedly read %s", phase, keyPath)
			}
		} else {
			for p, want := range map[string]os.FileMode{keyDir: 0o700, keyPath: 0o600, lockPath: 0o600} {
				fi, err := os.Lstat(p)
				if err != nil || fi.Mode()&secretstore.PermMask != want {
					t.Fatalf("%s %s stat: fi=%v err=%v", phase, p, fi, err)
				}
				if err := secretstore.CheckNoACLPath(p); err != nil {
					t.Fatalf("%s %s unexpected ACL: %v", phase, p, err)
				}
			}
		}
	}
	verifyPermissions("post-enroll")

	// 3. Verify signing + scoped token + rulesets + revocation with key1.
	pubEnv := []string{"BASECAMP_GITHUB_SYNTHETIC_ENDPOINT=" + ghServer.URL}
	pubArgs := []string{
		"publish", "-verify-app", "-execution-events",
		"-repo", "owner/repo", "-repo-id", "7",
		"-app-id", "5", "-installation-id", "6",
		"-app-key-dir", keyDir,
		"-ci-check", "checks/test", "-ci-app-id", "42",
	}
	code, stdout, stderr = runAs(nil, pubEnv, cfg.basecampBin, pubArgs...)
	if code != 0 {
		t.Fatalf("publish -verify-app (key1) failed (%d): stdout=%s stderr=%s", code, stdout, stderr)
	}
	assertNoLeaks("verify-key1", stdout, stderr)
	for _, want := range []string{
		`"stage":"app_signing","outcome":"passed"`,
		`"stage":"app_scope","outcome":"passed"`,
		`"stage":"repository_protection","outcome":"passed"`,
		`"stage":"installation_token_cleanup","outcome":"passed"`,
		`"stage":"publisher","outcome":"passed"`,
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("verify-key1 missing event %s in:\n%s", want, stdout)
		}
	}

	// 4. Replace key1 with key2 (PKCS#8) atomically over private stdin pipe.
	code, stdout, stderr = runAs(pem2, nil, cfg.basecampBin, "app-key", "-dir", keyDir, "replace")
	if code != 0 {
		t.Fatalf("app-key replace failed (%d): stdout=%s stderr=%s", code, stdout, stderr)
	}
	assertNoLeaks("replace", stdout, stderr)
	if !strings.Contains(stdout, "Replaced GitHub App signing key") || !strings.Contains(stdout, "GitHub App settings") {
		t.Fatalf("unexpected replace output: %s", stdout)
	}
	verifyPermissions("post-replace")

	// Server still expecting key1 must reject key2's JWT (proving key actually rotated).
	code, stdout, stderr = runAs(nil, pubEnv, cfg.basecampBin, pubArgs...)
	if code == 0 {
		t.Fatal("expected publish -verify-app to fail when synthetic GitHub still expects key1")
	}
	assertNoLeaks("verify-key2-before-github-update", stdout, stderr)

	// Update synthetic GitHub to key2; publish -verify-app passes.
	mu.Lock()
	activePub = &key2.PublicKey
	mu.Unlock()
	code, stdout, stderr = runAs(nil, pubEnv, cfg.basecampBin, pubArgs...)
	if code != 0 {
		t.Fatalf("publish -verify-app (key2) failed (%d): stdout=%s stderr=%s", code, stdout, stderr)
	}
	assertNoLeaks("verify-key2", stdout, stderr)

	mu.Lock()
	if minted != 2 || revoke != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 minted and 2 revoked tokens, got minted=%d revoke=%d", minted, revoke)
	}
	mu.Unlock()

	// 5. Explicit local removal distinguishes local removal from remote GitHub revocation.
	code, stdout, stderr = runAs(nil, nil, cfg.basecampBin, "app-key", "-dir", keyDir, "remove")
	if code != 0 {
		t.Fatalf("app-key remove failed (%d): stdout=%s stderr=%s", code, stdout, stderr)
	}
	assertNoLeaks("remove", stdout, stderr)
	if !strings.Contains(stdout, "Removed local GitHub App signing key") || !strings.Contains(stdout, "Remote GitHub key revocation was NOT performed") {
		t.Fatalf("remove output did not clearly distinguish local removal from remote revocation: %s", stdout)
	}
	if cfg.serviceUser != "" {
		if code, _, _ := runAs(nil, nil, "/bin/test", "-e", keyPath); code == 0 {
			t.Fatal("app-key.pem still exists under service account after remove")
		}
	} else {
		if _, err := os.Lstat(keyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("app-key.pem still exists after remove: %v", err)
		}
	}

	// 6. Post-removal publish fails closed at app_signing with zero additional mints.
	code, stdout, stderr = runAs(nil, pubEnv, cfg.basecampBin, pubArgs...)
	if code == 0 {
		t.Fatal("expected publish -verify-app to fail after key removal")
	}
	assertNoLeaks("verify-after-remove", stdout, stderr)
	if !strings.Contains(stdout, `"stage":"app_signing","outcome":"failed","reason":"check_app_key_and_signing_authorization"`) {
		t.Fatalf("expected app_signing failure event after removal, got:\n%s", stdout)
	}
	mu.Lock()
	if minted != 2 {
		mu.Unlock()
		t.Fatalf("expected zero mints after key removal, got minted=%d", minted)
	}
	mu.Unlock()

	// 7. Standing policy `-policy` integration (local check).
	if cfg.serviceUser == "" {
		policyPath := filepath.Join(secretsDir, "policy.json")
		policyJSON, _ := json.Marshal(map[string]any{
			"expires_at":          time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"max_attempts":        1,
			"included_usage_only": true,
			"tart":                "/usr/bin/false",
			"image":               filepath.Join(secretsDir, "absent.raw"),
			"image_sha256":        strings.Repeat("a", 64),
			"codex":               "/usr/bin/false",
			"source":              secretsDir,
			"repository":          "owner/repo",
			"repository_id":       7,
			"app_id":              5,
			"installation_id":     6,
			"app_key_dir":         keyDir,
			"required_check":      "checks/test",
			"ci_app_id":           42,
			"github_home":         secretsDir,
			"publisher":           cfg.basecampBin,
			"publisher_sha256":    strings.Repeat("b", 64),
			"allowed_paths":       []string{"README.md"},
			"subscription": map[string]any{
				"store_dir": filepath.Join(secretsDir, "siwc"),
			},
		})
		if err := os.WriteFile(policyPath, policyJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr = runAs(pem1, nil, cfg.basecampBin, "app-key", "-policy", policyPath, "enroll")
		if code != 0 {
			t.Fatalf("app-key -policy enroll failed (%d): stdout=%s stderr=%s", code, stdout, stderr)
		}
		code, stdout, stderr = runAs(nil, nil, cfg.basecampBin, "app-key", "-policy", policyPath, "remove")
		if code != 0 {
			t.Fatalf("app-key -policy remove failed (%d): stdout=%s stderr=%s", code, stdout, stderr)
		}

		// Overlapping app_key_dir and subscription.store_dir in standing policy must be rejected.
		overlapPath := filepath.Join(secretsDir, "overlap-policy.json")
		overlapJSON, _ := json.Marshal(map[string]any{
			"expires_at":          time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"max_attempts":        1,
			"included_usage_only": true,
			"app_key_dir":         filepath.Join(secretsDir, "siwc"),
			"subscription": map[string]any{
				"store_dir": filepath.Join(secretsDir, "siwc"),
			},
		})
		if err := os.WriteFile(overlapPath, overlapJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr = runAs(pem1, nil, cfg.basecampBin, "app-key", "-policy", overlapPath, "enroll")
		if code == 0 || !strings.Contains(stderr, "separate from subscription.store_dir") {
			t.Fatalf("expected overlapping policy dir rejection, got code=%d stderr=%s", code, stderr)
		}

		// Legacy app_keychain field in standing policy must be rejected by strict JSON decoding.
		legacyPath := filepath.Join(secretsDir, "legacy-policy.json")
		if err := os.WriteFile(legacyPath, []byte(`{"app_keychain":"/tmp/old.keychain-db"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr = runAs(pem1, nil, cfg.basecampBin, "app-key", "-policy", legacyPath, "enroll")
		if code == 0 || !strings.Contains(stderr, "invalid standing policy JSON") {
			t.Fatalf("expected legacy app_keychain rejection, got code=%d stderr=%s", code, stderr)
		}
	}
}

func verifyJWTWithPub(token string, pub *rsa.PublicKey, wantAppID string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9" {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}
	now := time.Now().Unix()
	return json.Unmarshal(payload, &claims) == nil && claims.Iss == wantAppID &&
		claims.Iat <= now && claims.Exp > now && claims.Exp <= now+600
}
