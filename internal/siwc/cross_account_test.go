package siwc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCrossAccountCLIFlowLocal exercises the compiled native Go basecamp CLI
// end-to-end without Node, npm, or DevKit: PTY enrollment handoff, loopback
// callback negative checks, 0700/0600 file persistence, unattended standing
// preflight refresh-token rotation, explicit revocation, and cleanup.
func TestCrossAccountCLIFlowLocal(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("PTY script(1) syntax and macOS stat checks are darwin-specific")
	}
	bin := filepath.Join(t.TempDir(), "basecamp-synthetic")
	build := exec.Command("go", "build", "-tags", "siwcsynthetic", "-o", bin, "../../cmd/basecamp")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build synthetic basecamp binary: %v\n%s", err, out)
	}
	runCrossAccountCLI(t, crossAccountConfig{
		basecampBin: bin,
	})
}

// TestDedicatedAccountCrossContext is invoked by scripts/verify-siwc-dedicated-account.sh
// for owner-operated live UID/GID 5500 <-> personal Safari verification with zero
// host activation, zero real credentials, zero operational inference, and zero JS/Node.
func TestDedicatedAccountCrossContext(t *testing.T) {
	if os.Getenv("BASECAMP_VERIFY_DEDICATED_ACCOUNT") != "1" {
		t.Skip("set BASECAMP_VERIFY_DEDICATED_ACCOUNT=1 (via scripts/verify-siwc-dedicated-account.sh) to run dedicated-account verification")
	}
	bin := os.Getenv("BASECAMP_SYNTHETIC_BIN")
	user := os.Getenv("BASECAMP_SERVICE_USER")
	home := os.Getenv("BASECAMP_SERVICE_HOME")
	if bin == "" || user == "" || home == "" {
		t.Fatal("BASECAMP_SYNTHETIC_BIN, BASECAMP_SERVICE_USER, and BASECAMP_SERVICE_HOME are required")
	}
	runCrossAccountCLI(t, crossAccountConfig{
		basecampBin: bin,
		serviceUser: user,
		serviceHome: home,
		openBrowser: os.Getenv("BASECAMP_OPEN_BROWSER") == "1",
	})
}

type crossAccountConfig struct {
	basecampBin string
	serviceUser string
	serviceHome string
	openBrowser bool
}

func runCrossAccountCLI(t *testing.T, cfg crossAccountConfig) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	const (
		hostID   = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c"
		clientID = "oaiapp_cross_account_fixture"
		subject  = "synthetic-cross-account-owner"
		authCode = "synthetic-cross-account-code"
	)

	var (
		mu                 sync.Mutex
		expectedChallenge  string
		expectedNonce      string
		expectedRedirect   string
		browserUserAgent   string
		refreshCount       int
		modelsChecks       int
		activeRefresh      = map[string]bool{}
		revokedTokens      []string
		issuedAccessTokens []string
	)
	makeAccessToken := func(epoch int64, seq int) string {
		tok := signTestJWT(t, key, "RS256", "cross-account-fixture", map[string]any{
			"iss":       DefaultIssuer,
			"aud":       DefaultResource,
			"client_id": clientID,
			"scope":     "chatgpt.tokens.use.direct resource.invoke",
			"sub":       subject,
			"jti":       fmt.Sprintf("synthetic-at-%d", seq),
			"iat":       epoch,
			"exp":       epoch + 3600,
		})
		issuedAccessTokens = append(issuedAccessTokens, tok)
		return tok
	}

	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		epoch := time.Now().Unix()
		switch r.URL.Path {
		case "/api/accounts/authorize":
			ua := r.Header.Get("User-Agent")
			if len(ua) > 120 {
				ua = ua[:120]
			}
			browserUserAgent = ua
			cb, err := url.Parse(r.URL.Query().Get("redirect_uri"))
			if err != nil || cb.Hostname() != "127.0.0.1" || cb.Path != CallbackPath {
				http.Error(w, "invalid redirect", http.StatusBadRequest)
				return
			}
			q := cb.Query()
			q.Set("code", authCode)
			q.Set("state", r.URL.Query().Get("state"))
			cb.RawQuery = q.Encode()
			w.Header().Set("Location", cb.String())
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusFound)
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 DefaultIssuer,
				"authorization_endpoint": DefaultIssuer + "/api/accounts/authorize",
				"token_endpoint":         DefaultIssuer + "/api/accounts/oauth/token",
				"jwks_uri":               DefaultIssuer + "/.well-known/jwks.json",
				"revocation_endpoint":    DefaultIssuer + "/api/accounts/oauth/revoke",
			})
		case "/.well-known/jwks.json":
			eBytes := big.NewInt(int64(key.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "alg": "RS256", "kid": "cross-account-fixture", "use": "sig",
					"n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		case "/api/accounts/oauth/token":
			_ = r.ParseForm()
			switch r.Form.Get("grant_type") {
			case "authorization_code":
				sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
				if r.Form.Get("client_id") != clientID ||
					r.Form.Get("code") != authCode ||
					r.Form.Get("redirect_uri") != expectedRedirect ||
					base64.RawURLEncoding.EncodeToString(sum[:]) != expectedChallenge {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
					return
				}
				rt := "synthetic-rt-1"
				activeRefresh[rt] = true
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id_token": signTestJWT(t, key, "RS256", "cross-account-fixture", map[string]any{
						"iss": DefaultIssuer, "aud": clientID, "sub": subject,
						"iat": epoch, "exp": epoch + 3600, "nonce": expectedNonce,
					}),
					"access_token":  makeAccessToken(epoch, 1),
					"refresh_token": rt,
					"token_type":    "Bearer",
					"expires_in":    3600,
					"scope":         "openid offline_access resource.invoke chatgpt.tokens.use.direct",
				})
			case "refresh_token":
				sent := r.Form.Get("refresh_token")
				if r.Form.Get("client_id") != clientID || !activeRefresh[sent] {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "refresh_token_reused"})
					return
				}
				delete(activeRefresh, sent)
				refreshCount++
				nextRT := fmt.Sprintf("synthetic-rt-%d", refreshCount+1)
				activeRefresh[nextRT] = true
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id_token": signTestJWT(t, key, "RS256", "cross-account-fixture", map[string]any{
						"iss": DefaultIssuer, "aud": clientID, "sub": subject,
						"iat": epoch, "exp": epoch + 3600,
					}),
					"access_token":  makeAccessToken(epoch, refreshCount+1),
					"refresh_token": nextRT,
					"token_type":    "Bearer",
					"expires_in":    3600,
					"scope":         "openid offline_access resource.invoke chatgpt.tokens.use.direct",
				})
			default:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "unsupported_grant_type"})
			}
		case "/api/accounts/oauth/revoke":
			_ = r.ParseForm()
			tok := r.Form.Get("token")
			delete(activeRefresh, tok)
			revokedTokens = append(revokedTokens, tok)
			w.WriteHeader(http.StatusOK)
		case "/v1/models":
			modelsChecks++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"slug": DefaultModel, "display_name": "Sol", "visibility": "list"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()

	runAs := func(stdinData string, envExtra []string, name string, args ...string) (int, string, string) {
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
		if stdinData != "" {
			cmd.Stdin = strings.NewReader(stdinData)
		}
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if ok := errorAs(err, &exitErr); ok {
				code = exitErr.ExitCode()
			} else {
				code = -1
			}
		}
		return code, outBuf.String(), errBuf.String()
	}

	var workDir string
	if cfg.serviceUser != "" {
		var b [6]byte
		_, _ = rand.Read(b[:])
		workDir = filepath.Join(cfg.serviceHome, "siwc-cross-account-"+hex.EncodeToString(b[:]))
		if code, _, stderr := runAs("", nil, "/usr/bin/install", "-d", "-m", "0700", workDir); code != 0 {
			t.Fatalf("create service workDir failed (%d): %s", code, stderr)
		}
		t.Cleanup(func() {
			_, _, _ = runAs("", nil, "/bin/rm", "-rf", "--", workDir)
			if code, _, _ := runAs("", nil, "/bin/test", "-e", workDir); code == 0 {
				t.Errorf("temporary service fixture directory still exists: %s", workDir)
			}
		})
	} else {
		workDir = evalTempServiceDir(t)
	}

	regPath := filepath.Join(workDir, "siwc-registration.json")
	policyPath := filepath.Join(workDir, "policy.json")
	storeDir := filepath.Join(workDir, "siwc")
	repoDir := filepath.Join(workDir, "repo")
	publisherPath := filepath.Join(workDir, "synthetic-publisher.sh")

	if code, _, stderr := runAs("", nil, "/bin/sh", "-c", `
		set -eu
		umask 077
		/bin/mkdir -m 0700 "$1"
		/usr/bin/git -C "$1" init --quiet --template= --initial-branch=main
		/usr/bin/git -C "$1" -c user.name='Basecamp Synthetic' -c user.email='synthetic@example.invalid' \
			-c commit.gpgsign=false commit --quiet --allow-empty -m 'synthetic base'
	`, "sh", repoDir); code != 0 {
		t.Fatalf("git init failed (%d): %s", code, stderr)
	}

	pubScript := `#!/bin/sh
set -eu
[ "$1 $2" = "publish -verify-app" ]
for stage in app_signing app_scope repository_base installation_token_cleanup publisher; do
  printf '{"stage":"%s","outcome":"passed"}\n' "$stage"
done
`
	pubSum := sha256.Sum256([]byte(pubScript))

	writeServiceFile := func(dest, content string, mode os.FileMode) {
		t.Helper()
		if cfg.serviceUser == "" {
			if err := os.WriteFile(dest, []byte(content), mode); err != nil {
				t.Fatal(err)
			}
			return
		}
		if code, _, stderr := runAs(content, nil, "/bin/sh", "-c",
			`umask 077 && /bin/cat > "$1" && /bin/chmod "$2" "$1"`,
			"sh", dest, fmt.Sprintf("%04o", mode)); code != 0 {
			t.Fatalf("write %s failed (%d): %s", dest, code, stderr)
		}
	}

	regJSON, _ := json.Marshal(RegistrationRecord{HostID: hostID, ClientID: clientID, Subject: subject})
	policyObj := map[string]any{
		"expires_at":          time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"max_attempts":        1,
		"included_usage_only": true,
		"tart":                "/usr/bin/false",
		"image":               filepath.Join(workDir, "absent-worker-image.raw"),
		"image_sha256":        strings.Repeat("a", 64),
		"codex":               "/usr/bin/false",
		"source":              repoDir,
		"repository":          "owner/repo",
		"repository_id":       1,
		"target_branch":       "main",
		"app_id":              2,
		"installation_id":     3,
		"app_key_dir":         filepath.Join(workDir, "github-app"),
		"publisher":           publisherPath,
		"publisher_sha256":    hex.EncodeToString(pubSum[:]),
		"allowed_paths":       []string{"README.md"},
		"subscription": map[string]any{
			"registration": regPath,
			"store_dir":    storeDir,
			"model":        DefaultModel,
		},
	}
	policyJSON, _ := json.MarshalIndent(policyObj, "", "  ")

	writeServiceFile(publisherPath, pubScript, 0o700)
	writeServiceFile(regPath, string(regJSON)+"\n", 0o600)
	writeServiceFile(policyPath, string(policyJSON)+"\n", 0o600)

	// 1. Run `basecamp subscription -policy <policy> enroll` inside a real PTY via /usr/bin/script.
	timeout := 15 * time.Second
	if cfg.openBrowser {
		timeout = 45 * time.Second
	}
	enrollCtx, cancelEnroll := context.WithTimeout(t.Context(), timeout)
	defer cancelEnroll()

	var enrollCmd *exec.Cmd
	if cfg.serviceUser != "" {
		enrollCmd = exec.CommandContext(enrollCtx, "/usr/bin/sudo",
			"-n", "-u", cfg.serviceUser, "--",
			"/usr/bin/env", "-i",
			"HOME="+cfg.serviceHome,
			"USER="+cfg.serviceUser,
			"LOGNAME="+cfg.serviceUser,
			"SHELL=/usr/bin/false",
			"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
			"BASECAMP_SIWC_SYNTHETIC_ENDPOINT="+provider.URL,
			"/usr/bin/script", "-q", "/dev/null",
			cfg.basecampBin, "subscription", "-policy", policyPath, "enroll",
		)
	} else {
		enrollCmd = exec.CommandContext(enrollCtx, "/usr/bin/script", "-q", "/dev/null",
			cfg.basecampBin, "subscription", "-policy", policyPath, "enroll")
		enrollCmd.Env = []string{
			"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
			"BASECAMP_SIWC_SYNTHETIC_ENDPOINT=" + provider.URL,
		}
	}
	enrollCmd.Dir = "/"
	outPipe, err := enrollCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	enrollCmd.Stderr = enrollCmd.Stdout
	if err := enrollCmd.Start(); err != nil {
		t.Fatalf("start enroll in PTY: %v", err)
	}

	authURLPattern := regexp.MustCompile(`(https://auth\.openai\.com/api/accounts/authorize\?[^\s\r\n]+)[\r\n]`)
	var (
		transcript     bytes.Buffer
		handoffStarted bool
		replayURL      string
		callbackErr    error
		cbDone         = make(chan struct{})
	)
	buf := make([]byte, 4096)
	for {
		n, readErr := outPipe.Read(buf)
		if n > 0 {
			transcript.Write(buf[:n])
			if !handoffStarted {
				if m := authURLPattern.FindStringSubmatch(transcript.String()); len(m) == 2 {
					handoffStarted = true
					rawAuthURL := m[1]
					go func() {
						defer close(cbDone)
						authURL, err := url.Parse(rawAuthURL)
						if err != nil {
							callbackErr = err
							return
						}
						q := authURL.Query()
						if q.Get("client_id") != clientID || q.Get("ext_agent_host_id") != hostID || q.Get("code_challenge_method") != "S256" {
							callbackErr = fmt.Errorf("unexpected authorize URL params: %s", rawAuthURL)
							return
						}
						mu.Lock()
						expectedChallenge = q.Get("code_challenge")
						expectedNonce = q.Get("nonce")
						expectedRedirect = q.Get("redirect_uri")
						mu.Unlock()

						cbURL, err := url.Parse(q.Get("redirect_uri"))
						if err != nil || cbURL.Hostname() != "127.0.0.1" || cbURL.Path != CallbackPath {
							callbackErr = fmt.Errorf("invalid redirect_uri: %q", q.Get("redirect_uri"))
							return
						}
						state := q.Get("state")
						hc := &http.Client{Timeout: 5 * time.Second}

						// Negative callback checks against service-owned loopback listener:
						postReq, _ := http.NewRequest(http.MethodPost, cbURL.String()+"?code="+authCode+"&state="+url.QueryEscape(state), nil)
						if resp, err := hc.Do(postReq); err != nil || resp.StatusCode != http.StatusNotFound {
							callbackErr = fmt.Errorf("POST callback expected 404, got resp=%v err=%v", resp, err)
							return
						} else {
							resp.Body.Close()
						}
						if resp, err := hc.Get("http://" + cbURL.Host + "/not-callback"); err != nil || resp.StatusCode != http.StatusNotFound {
							callbackErr = fmt.Errorf("wrong path expected 404, got resp=%v err=%v", resp, err)
							return
						} else {
							resp.Body.Close()
						}
						badHostReq, _ := http.NewRequest(http.MethodGet, cbURL.String()+"?code="+authCode+"&state="+url.QueryEscape(state), nil)
						badHostReq.Host = "evil.example"
						if resp, err := hc.Do(badHostReq); err != nil || resp.StatusCode != http.StatusNotFound {
							callbackErr = fmt.Errorf("wrong host expected 404, got resp=%v err=%v", resp, err)
							return
						} else {
							resp.Body.Close()
						}
						if resp, err := hc.Get(cbURL.String() + "?code=" + authCode + "&state=invalid-state"); err != nil || resp.StatusCode != http.StatusBadRequest {
							callbackErr = fmt.Errorf("wrong state expected 400, got resp=%v err=%v", resp, err)
							return
						} else {
							resp.Body.Close()
						}

						goodURL := cbURL.String() + "?code=" + authCode + "&state=" + url.QueryEscape(state)
						replayURL = goodURL
						if cfg.openBrowser {
							synthAuth := provider.URL + "/api/accounts/authorize?" + authURL.RawQuery
							if err := exec.Command("/usr/bin/open", synthAuth).Run(); err != nil {
								callbackErr = fmt.Errorf("personal /usr/bin/open failed: %w", err)
								return
							}
						} else {
							if resp, err := hc.Get(goodURL); err != nil || resp.StatusCode != http.StatusOK {
								callbackErr = fmt.Errorf("valid callback expected 200, got resp=%v err=%v", resp, err)
								return
							} else {
								resp.Body.Close()
							}
						}
					}()
				}
			}
		}
		if readErr != nil {
			break
		}
	}
	waitErr := enrollCmd.Wait()
	if handoffStarted {
		<-cbDone
	}
	if callbackErr != nil {
		t.Fatalf("callback failed: %v\ntranscript:\n%s", callbackErr, transcript.String())
	}
	if waitErr != nil {
		t.Fatalf("enroll exited with error %v\ntranscript:\n%s", waitErr, transcript.String())
	}
	if !handoffStarted {
		t.Fatalf("authorize URL was never emitted on terminal:\n%s", transcript.String())
	}
	if cfg.openBrowser {
		mu.Lock()
		ua := browserUserAgent
		mu.Unlock()
		if ua == "" {
			t.Fatal("personal browser never reached synthetic OAuth /api/accounts/authorize")
		}
		t.Logf("personal browser User-Agent: %s", ua)
	}
	mu.Lock()
	for _, secret := range append([]string{"synthetic-rt-1"}, issuedAccessTokens...) {
		if strings.Contains(transcript.String(), secret) {
			mu.Unlock()
			t.Fatal("secret leaked into enrollment terminal output")
		}
	}
	mu.Unlock()

	// 2. Callback replay after completion must fail.
	if resp, err := (&http.Client{Timeout: time.Second}).Get(replayURL); err == nil {
		resp.Body.Close()
		t.Fatal("callback replay succeeded after enrollment")
	}

	// 3. Verify store permissions, zero ACLs, zero temp files, and personal denial.
	sessionPath := filepath.Join(storeDir, "session.json")
	lockPath := filepath.Join(storeDir, "session.lock")
	verifyStore := func(phase string) {
		t.Helper()
		if cfg.serviceUser != "" {
			code, out, stderr := runAs("", nil, "/usr/bin/stat", "-f", "%Su:%Sg:%Lp", storeDir)
			if code != 0 || strings.TrimSpace(out) != cfg.serviceUser+":"+cfg.serviceUser+":700" {
				t.Fatalf("%s storeDir stat: code=%d out=%q err=%s", phase, code, out, stderr)
			}
			for _, p := range []string{sessionPath, lockPath} {
				code, out, stderr = runAs("", nil, "/usr/bin/stat", "-f", "%Su:%Sg:%Lp", p)
				if code != 0 || strings.TrimSpace(out) != cfg.serviceUser+":"+cfg.serviceUser+":600" {
					t.Fatalf("%s file stat %s: code=%d out=%q err=%s", phase, p, code, out, stderr)
				}
			}
			code, out, stderr = runAs("", nil, "/bin/ls", "-A", storeDir)
			if code != 0 || strings.TrimSpace(out) != "session.json\nsession.lock" {
				t.Fatalf("%s unexpected storeDir entries: code=%d out=%q err=%s", phase, code, out, stderr)
			}
			// Ordinary personal account must be denied reading storeDir and session.json.
			if _, err := os.ReadDir(storeDir); err == nil {
				t.Fatalf("%s personal account unexpectedly listed %s", phase, storeDir)
			}
			if _, err := os.ReadFile(sessionPath); err == nil {
				t.Fatalf("%s personal account unexpectedly read %s", phase, sessionPath)
			}
		} else {
			for p, want := range map[string]os.FileMode{storeDir: 0o700, sessionPath: 0o600, lockPath: 0o600} {
				info, err := os.Lstat(p)
				if err != nil || info.Mode().Perm() != want {
					t.Fatalf("%s %s mode=%v err=%v", phase, p, info, err)
				}
				if err := checkNoACLPath(p); err != nil {
					t.Fatalf("%s %s unexpected ACL: %v", phase, p, err)
				}
			}
			entries, err := os.ReadDir(storeDir)
			if err != nil || len(entries) != 2 {
				t.Fatalf("%s unexpected store entries: %v %v", phase, entries, err)
			}
		}
	}
	verifyStore("post-enroll")

	// 3b. Run `basecamp subscription -policy <policy> models` using the enrolled session
	//     and verify available model identifiers/display names with zero credential leakage.
	code, modelsOut, modelsErr := runAs("", []string{"BASECAMP_SIWC_SYNTHETIC_ENDPOINT=" + provider.URL},
		cfg.basecampBin, "subscription", "-policy", policyPath, "models")
	if code != 0 {
		t.Fatalf("subscription models failed (%d): stdout=%s stderr=%s", code, modelsOut, modelsErr)
	}
	var modelsPayload struct {
		ConfiguredModel          string  `json:"configured_model"`
		ConfiguredModelAvailable *bool   `json:"configured_model_available"`
		Models                   []Model `json:"models"`
	}
	if err := json.Unmarshal([]byte(modelsOut), &modelsPayload); err != nil {
		t.Fatalf("invalid models JSON output: %v\n%s", err, modelsOut)
	}
	if modelsPayload.ConfiguredModel != DefaultModel || modelsPayload.ConfiguredModelAvailable == nil || !*modelsPayload.ConfiguredModelAvailable ||
		len(modelsPayload.Models) != 1 || modelsPayload.Models[0].Slug != DefaultModel || modelsPayload.Models[0].DisplayName != "Sol" {
		t.Fatalf("unexpected subscription models payload: %+v", modelsPayload)
	}
	mu.Lock()
	for _, secret := range append([]string{"synthetic-rt-1"}, issuedAccessTokens...) {
		if strings.Contains(modelsOut, secret) || strings.Contains(modelsErr, secret) {
			mu.Unlock()
			t.Fatal("secret leaked in subscription models output")
		}
	}
	mu.Unlock()
	verifyStore("post-models")

	// 4. Expire credentials.expiresAt in session.json (pure Go/shell, zero Node!)
	//    and run `basecamp unattended` standing preflight rotation.
	var sessionBytes string
	if cfg.serviceUser != "" {
		code, out, stderr := runAs("", nil, "/bin/cat", sessionPath)
		if code != 0 {
			t.Fatalf("read service session.json: %d %s", code, stderr)
		}
		sessionBytes = out
	} else {
		raw, err := os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		sessionBytes = string(raw)
	}
	var rec SessionRecord
	if err := json.Unmarshal([]byte(sessionBytes), &rec); err != nil || rec.Credentials == nil || rec.Credentials.RefreshToken != "synthetic-rt-1" {
		t.Fatalf("unexpected enrolled session.json: %v %+v", err, rec)
	}
	rec.Credentials.ExpiresAt = 1
	expiredBytes, _ := json.Marshal(&rec)
	writeServiceFile(sessionPath, string(expiredBytes)+"\n", 0o600)

	code, rotOut, rotErr := runAs("", []string{"BASECAMP_SIWC_SYNTHETIC_ENDPOINT=" + provider.URL},
		cfg.basecampBin, "unattended", "-policy", policyPath, "-task", "Synthetic SIWC rotation check")
	if code == 0 {
		t.Fatal("expected unattended fixture to stop at absent synthetic worker image")
	}
	if !strings.Contains(rotErr, "subscription_preflight passed") || !strings.Contains(rotErr, "worker_provision failed") {
		t.Fatalf("unexpected unattended preflight stderr:\n%s", rotErr)
	}
	mu.Lock()
	if refreshCount != 1 || modelsChecks != 2 {
		mu.Unlock()
		t.Fatalf("expected 1 refresh and 2 models checks (list + preflight), got refreshes=%d models=%d", refreshCount, modelsChecks)
	}
	for _, secret := range append([]string{"synthetic-rt-1", "synthetic-rt-2"}, issuedAccessTokens...) {
		if strings.Contains(rotOut, secret) || strings.Contains(rotErr, secret) {
			mu.Unlock()
			t.Fatal("secret leaked in unattended output")
		}
	}
	mu.Unlock()
	verifyStore("post-rotation")

	// Verify rotated record on disk.
	if cfg.serviceUser != "" {
		code, out, stderr := runAs("", nil, "/bin/cat", sessionPath)
		if code != 0 {
			t.Fatalf("read rotated session.json: %d %s", code, stderr)
		}
		sessionBytes = out
	} else {
		raw, err := os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		sessionBytes = string(raw)
	}
	var rotatedRec SessionRecord
	if err := json.Unmarshal([]byte(sessionBytes), &rotatedRec); err != nil ||
		rotatedRec.ClientID != clientID || rotatedRec.Subject != subject ||
		rotatedRec.Credentials == nil || rotatedRec.Credentials.RefreshToken != "synthetic-rt-2" ||
		rotatedRec.PendingRefresh != nil {
		t.Fatalf("unexpected rotated session.json: %v %+v", err, rotatedRec)
	}

	// 5. Explicit revocation revokes the rotated token and removes session.json.
	code, _, revErr := runAs("", []string{"BASECAMP_SIWC_SYNTHETIC_ENDPOINT=" + provider.URL},
		cfg.basecampBin, "subscription", "-policy", policyPath, "revoke")
	if code != 0 {
		t.Fatalf("revoke failed (%d): %s", code, revErr)
	}
	mu.Lock()
	if len(revokedTokens) != 1 || revokedTokens[0] != "synthetic-rt-2" {
		mu.Unlock()
		t.Fatalf("unexpected revokedTokens: %v", revokedTokens)
	}
	mu.Unlock()
	if code, _, _ := runAs("", nil, "/bin/test", "-e", sessionPath); code == 0 {
		t.Fatal("session.json remained after revoke")
	}
}

func errorAs(err error, target **exec.ExitError) bool {
	if e, ok := err.(*exec.ExitError); ok {
		*target = e
		return true
	}
	return false
}
