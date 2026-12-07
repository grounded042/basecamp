package siwc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	probePrefixLimit = 16 << 10
	probeTimeout     = 20 * time.Second
)

var (
	sseStartPattern  = regexp.MustCompile(`^(?::[^\r\n]*(?:\r\n|\n|\r))*(?:event|data):[^\r\n]*[\r\n]`)
	htmlStartPattern = regexp.MustCompile(`(?i)^<(?:!doctype\s+html\b|html\b)`)
)

// SupervisedOptions configures a one-shot supervised SIWC trial, registration
// reuse, host-only response probe, or supervised worker/draft launch.
type SupervisedOptions struct {
	Client           *Client
	HostID           string
	RegistrationPath string
	ProbeOnly        bool
	Model            string
	OpenBrowser      func(context.Context, string) error
	Confirm          func(ctx context.Context, word string) (bool, error)
	Launch           func(ctx context.Context, accessToken string) (bool, error)
	Report           func(message string)
	ResponseURL      string // test override only; defaults to https://api.openai.com/v1/responses
	ProbeClient      *http.Client
}

// RunSupervised implements the native Go supervised SIWC registration, browser
// sign-in, usage confirmation, model eligibility check, optional response probe
// or job launch, and guaranteed session revocation.
func RunSupervised(ctx context.Context, opts SupervisedOptions) (succeeded bool) {
	report := opts.Report
	if report == nil {
		report = func(string) {}
	}
	if !hostIDPattern.MatchString(opts.HostID) || !filepath.IsAbs(opts.RegistrationPath) ||
		filepath.Clean(opts.RegistrationPath) != opts.RegistrationPath ||
		opts.RegistrationPath == "/nix/store" || strings.HasPrefix(opts.RegistrationPath, "/nix/store/") {
		report("Expected a valid host UUID and clean absolute registration path.")
		return false
	}
	if opts.OpenBrowser == nil || opts.Confirm == nil {
		report("Supervised sign-in requires browser handoff and operator confirmation.")
		return false
	}
	if !opts.ProbeOnly && opts.Launch == nil {
		report("Supervised job launch callback is required.")
		return false
	}
	client := opts.Client
	if client == nil {
		client = NewClient()
	}
	modelSlug := opts.Model
	if modelSlug == "" {
		modelSlug = DefaultModel
	}
	if err := ValidateModelSlug(modelSlug); err != nil {
		report("Expected a valid subscription model identifier.")
		return false
	}
	owner, err := currentOwner()
	if err != nil {
		report("Could not check the reviewed operator inputs.")
		return false
	}

	lockDir := opts.RegistrationPath + ".lock"
	locked := false
	var connection *SessionRecord
	phase := "lock the basecamp registration for this trial"

	defer func() {
		if connection != nil && (connection.Credentials != nil || connection.PendingRefresh != nil) {
			revokeCtx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			if err := client.Revoke(revokeCtx, connection); err != nil {
				succeeded = false
				report("Revocation could not be confirmed. Disconnect basecamp in ChatGPT settings.")
			}
		}
		if locked {
			if err := os.RemoveAll(lockDir); err != nil {
				succeeded = false
				report("Could not remove the basecamp registration lock.")
			}
		}
	}()

	if err := os.Mkdir(lockDir, 0o700); err != nil {
		report("Could not " + phase + ".")
		return false
	}
	locked = true

	saveRegistration := func(clientID, subject string) error {
		if !clientIDPattern.MatchString(clientID) {
			return errors.New("invalid issued client ID")
		}
		rec := RegistrationRecord{HostID: opts.HostID, ClientID: clientID, Subject: subject}
		data, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		tmp := filepath.Join(lockDir, "next")
		f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, storeFilePerm)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(data)
		syncErr := syncFile(f)
		closeErr := f.Close()
		if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if err := os.Rename(tmp, opts.RegistrationPath); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if parentFile, err := os.OpenFile(filepath.Dir(opts.RegistrationPath), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0); err == nil {
			_ = syncFile(parentFile)
			_ = parentFile.Close()
		}
		return nil
	}

	phase = "read the basecamp registration for this Mac"
	previous, exists, err := readOptionalRegistration(opts.RegistrationPath, opts.HostID, owner)
	if err != nil {
		report("Could not " + phase + ".")
		return false
	}
	if opts.ProbeOnly && (!exists || previous.Subject == "") {
		report("The response probe requires the saved, verified basecamp registration.")
		return false
	}

	phase = "authorize the dedicated basecamp registration"
	authCtx, cancelAuth := context.WithTimeout(ctx, 5*time.Minute)
	var onReg func(string) error
	if !exists {
		onReg = func(clientID string) error {
			return saveRegistration(clientID, "")
		}
	}
	connection, err = client.Authorize(authCtx, AuthorizeOptions{
		AppName:         DefaultAppName,
		HostID:          opts.HostID,
		SavedClientID:   previous.ClientID,
		ExpectedSubject: previous.Subject,
		OpenBrowser:     opts.OpenBrowser,
		OnRegistration:  onReg,
	})
	cancelAuth()
	if err != nil {
		report("Could not " + phase + ".")
		if errors.Is(err, ErrRevocationConfirmed) {
			report("OpenAI confirmed remote revocation of the rejected sign-in credentials.")
		} else if connection == nil {
			report("If you granted browser access, disconnect basecamp in ChatGPT settings.")
		}
		return false
	}

	phase = "save the verified basecamp registration"
	if !exists || previous.Subject == "" {
		if err := saveRegistration(connection.ClientID, connection.Subject); err != nil {
			report("Could not " + phase + ".")
			return false
		}
	}

	if !slices.Contains(connection.Scopes, "chatgpt.tokens.use.direct") ||
		!slices.Contains(connection.Scopes, "resource.invoke") ||
		connection.Credentials == nil || connection.Credentials.RefreshToken == "" {
		report("The dedicated registration did not grant ChatGPT plan usage and revocation access.")
		return false
	}

	word := "run"
	if opts.ProbeOnly {
		word = "probe"
	}
	confirmCtx, cancelConfirm := context.WithTimeout(ctx, 5*time.Minute)
	confirmed, err := opts.Confirm(confirmCtx, word)
	cancelConfirm()
	if err != nil || !confirmed {
		return false
	}

	phase = "verify the account model catalog"
	modelsCtx, cancelModels := context.WithTimeout(ctx, 15*time.Second)
	models, err := client.ListModels(modelsCtx, connection.Credentials.AccessToken)
	cancelModels()
	if err != nil {
		report("Could not " + phase + ".")
		return false
	}
	if !slices.ContainsFunc(models, func(m Model) bool { return m.Slug == modelSlug }) {
		report(fmt.Sprintf("The selected account does not list %s. The trial stopped before inference.", modelSlug))
		return false
	}

	if opts.ProbeOnly {
		phase = "complete the host-only response probe"
		ok, err := ProbeResponse(ctx, ProbeOptions{
			AccessToken: connection.Credentials.AccessToken,
			Model:       modelSlug,
			TargetURL:   opts.ResponseURL,
			HTTPClient:  opts.ProbeClient,
			Report:      report,
		})
		if err != nil {
			report("Could not " + phase + ".")
			return false
		}
		succeeded = ok
		return succeeded
	}

	phase = "complete the disposable worker job"
	if err := ctx.Err(); err != nil {
		report("Could not " + phase + ".")
		return false
	}
	ok, err := opts.Launch(ctx, connection.Credentials.AccessToken)
	if err != nil {
		report("Could not " + phase + ".")
		return false
	}
	succeeded = ok
	return succeeded
}

func readOptionalRegistration(name, wantHostID string, owner ownerID) (RegistrationRecord, bool, error) {
	var reg RegistrationRecord
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return reg, false, nil
		}
		return reg, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || checkOwnerAndMode(info, owner, false, storeFilePerm) != nil || info.Size() <= 0 || info.Size() > maxRecord {
		return reg, false, errors.New("registration must be an owner-only mode-0600 regular file")
	}
	if err := checkNoACLFD(f.Fd()); err != nil {
		return reg, false, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err != nil || len(data) == 0 || len(data) > maxRecord || json.Unmarshal(data, &reg) != nil {
		return reg, false, errors.New("invalid registration record")
	}
	if reg.HostID != wantHostID || !clientIDPattern.MatchString(reg.ClientID) {
		return reg, false, errors.New("invalid registration record")
	}
	return reg, true, nil
}

// ProbeOptions configures the bounded 16 KiB host-only SIWC response diagnostic.
type ProbeOptions struct {
	AccessToken string
	Model       string
	TargetURL   string
	HTTPClient  *http.Client
	Report      func(string)
}

// ProbeResponse performs one bounded, non-redirecting streaming POST to the
// Responses endpoint and reports only safe media-type, body-shape, and sanitized
// request-ID categories without recording raw headers or response bodies.
func ProbeResponse(ctx context.Context, opts ProbeOptions) (bool, error) {
	if opts.AccessToken == "" {
		return false, errors.New("access token required for response probe")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	target := opts.TargetURL
	if target == "" {
		target = DefaultResource + "/responses"
	}
	modelSlug := opts.Model
	if modelSlug == "" {
		modelSlug = DefaultModel
	}
	if err := ValidateModelSlug(modelSlug); err != nil {
		return false, err
	}
	report := opts.Report
	if report == nil {
		report = func(string) {}
	}
	clientReqID, err := randomUUIDv4()
	if err != nil {
		return false, err
	}
	payload, err := json.Marshal(map[string]any{
		"model":     modelSlug,
		"input":     []map[string]string{{"role": "user", "content": "Say exactly: Hello, world!"}},
		"reasoning": map[string]string{"effort": "low"},
		"store":     false,
		"stream":    true,
	})
	if err != nil {
		return false, err
	}
	report(fmt.Sprintf("SIWC response probe client request ID %s.", clientReqID))

	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Authorization", "Bearer "+opts.AccessToken)
	req.Header.Set("Originator", DefaultAppName)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("X-Client-Request-Id", clientReqID)

	hc := opts.HTTPClient
	if hc == nil {
		tr := &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			ResponseHeaderTimeout:  probeTimeout,
			MaxResponseHeaderBytes: 32 << 10,
			DisableKeepAlives:      true,
			DisableCompression:     true,
		}
		hc = &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	media := classifyMediaType(resp.Header.Get("Content-Type"))
	providerID := "unavailable"
	if raw := resp.Header.Get("X-Request-Id"); providerReqIDPat.MatchString(raw) {
		providerID = raw
	}
	shape := classifyProbeBody(resp)
	report(fmt.Sprintf("SIWC response probe: HTTP %d, media type %s, body %s, provider request ID %s.",
		resp.StatusCode, media, shape, providerID))
	return resp.StatusCode == http.StatusOK && media == "text/event-stream" && shape == "event-stream framing", nil
}

func classifyMediaType(header string) string {
	if header == "" {
		return "missing"
	}
	mediaType, _, err := mime.ParseMediaType(header)
	if err != nil {
		return "invalid"
	}
	switch mediaType {
	case "text/event-stream", "application/json", "application/problem+json", "text/html", "text/plain":
		return mediaType
	default:
		return "other"
	}
}

func classifyProbeBody(resp *http.Response) string {
	if resp.Header.Get("Content-Encoding") != "" {
		_ = resp.Body.Close()
		return "encoded"
	}
	prefix := make([]byte, probePrefixLimit)
	length := 0
	boundary := ""
	for length < len(prefix) {
		n, err := resp.Body.Read(prefix[length:])
		length += n
		if length == len(prefix) {
			boundary = "prefix limit"
			break
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			boundary = "interrupted"
			break
		}
	}
	_ = resp.Body.Close()

	text := strings.TrimLeft(string(prefix[:length]), " \t\r\n")
	if sseStartPattern.MatchString(text) {
		if boundary != "" {
			return fmt.Sprintf("event-stream framing (%s)", boundary)
		}
		return "event-stream framing"
	}
	if boundary != "" {
		return boundary
	}
	if length == 0 {
		return "empty"
	}
	if htmlStartPattern.MatchString(text) {
		return "HTML"
	}
	var obj map[string]any
	if json.Unmarshal([]byte(text), &obj) == nil && obj != nil {
		if _, hasErr := obj["error"]; hasErr {
			return "JSON error"
		}
		if _, hasDetail := obj["detail"]; hasDetail {
			return "JSON error"
		}
		if obj["object"] == "response" {
			return "JSON response"
		}
		return "JSON"
	}
	return "other"
}

func randomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
