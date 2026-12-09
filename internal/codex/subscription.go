package codex

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/siwc"
)

const (
	subscriptionProvider    = "basecamp-subscription"
	subscriptionURL         = "https://api.openai.com/v1/responses"
	subscriptionAudience    = "https://api.openai.com/v1"
	subscriptionTokenEnv    = "ACCESS_TOKEN"
	minInitialTokenLifetime = 2 * time.Minute
	proactiveRefreshWindow  = 3 * time.Minute
	minUsableAccessLifetime = 30 * time.Second
)

var subscriptionModelPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,199}$`)

func validateSubscriptionModel(model string) error {
	if !subscriptionModelPattern.MatchString(model) {
		return errors.New("subscription mode requires a valid approved model identifier")
	}
	return nil
}

// SubscriptionOptions configures optional inference limits, durable mid-task
// credential renewal, audit reporting, and controllable clocks.
type SubscriptionOptions struct {
	Audit       io.Writer
	Refresher   func(context.Context) (string, error)
	MaxRequests int // optional owner-configured cap (0 = unset)
	Now         func() time.Time
}

// NewSubscription reads one app-issued SIWC access token from a private pipe
// and binds Codex configuration, model catalog, and the inference request guard
// to the explicitly approved model identifier.
func NewSubscription(binary, model string, input io.Reader, audit io.Writer) (Agent, error) {
	return NewSubscriptionWithOptions(binary, model, input, SubscriptionOptions{Audit: audit})
}

// NewSubscriptionWithOptions constructs a subscription Codex agent with
// optional owner-configured limits and durable mid-task credential renewal.
func NewSubscriptionWithOptions(binary, model string, input io.Reader, opts SubscriptionOptions) (Agent, error) {
	if err := validateSubscriptionModel(model); err != nil {
		return Agent{}, err
	}
	if opts.MaxRequests < 0 {
		return Agent{}, errors.New("subscription inference request limit must be non-negative")
	}
	const maxToken = 8 << 10
	token, err := io.ReadAll(io.LimitReader(input, maxToken+1))
	if err != nil || len(token) > maxToken {
		return Agent{}, errors.New("cannot read a bounded SIWC access token")
	}
	value := strings.TrimSpace(string(token))
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	exp, ok := parsePlanAccessToken(value)
	if !ok || !exp.After(nowFn().Add(minInitialTokenLifetime)) {
		return Agent{}, errors.New("a fresh app-issued Sign in with ChatGPT access token is required")
	}
	return Agent{Binary: binary, subscription: &subscription{
		accessToken: value,
		tokenExp:    exp,
		localToken:  randomHex(),
		model:       model,
		target:      subscriptionURL,
		audit:       opts.Audit,
		refresher:   opts.Refresher,
		maxRequests: opts.MaxRequests,
		now:         nowFn,
	}}, nil
}

// ClassifySubscriptionError maps a SIWC session or model-catalog error to its
// allowlisted durable execution failure reason and optional HTTP status.
func ClassifySubscriptionError(err error) (execution.Reason, int) {
	reason := execution.SessionUnavailable
	var httpStatus int
	switch {
	case errors.Is(err, siwc.ErrSessionMissing):
		reason = execution.SessionMissing
	case errors.Is(err, siwc.ErrRotationStorage):
		reason = execution.SessionStorage
	case errors.Is(err, siwc.ErrSessionInvalid):
		reason = execution.SessionInvalid
	case errors.Is(err, siwc.ErrRenewalNotReady):
		reason = execution.RenewalNotReady
	case errors.Is(err, siwc.ErrRenewalFailed):
		reason = execution.RenewalFailed
	case errors.Is(err, siwc.ErrModelNotAvailable):
		reason = execution.EligibilityFailed
	case errors.Is(err, siwc.ErrModelCatalogHTTP):
		reason = execution.ModelCatalogHTTPFailed
		var mce *siwc.ModelCatalogError
		if errors.As(err, &mce) && mce.Status >= 100 && mce.Status <= 599 {
			httpStatus = mce.Status
		}
	case errors.Is(err, siwc.ErrModelCatalogMalformed):
		reason = execution.ModelCatalogMalformed
	case errors.Is(err, siwc.ErrModelCatalogNetwork):
		reason = execution.ModelCatalogNetworkFailed
	case errors.Is(err, siwc.ErrEligibility):
		reason = execution.EligibilityFailed
	}
	return reason, httpStatus
}

// RecordSubscriptionFailure records a safe allowlisted failure event for a
// SIWC preflight or mid-task renewal error, including any follow-up revocation
// outcome when credential storage rejected a rotation.
func RecordSubscriptionFailure(ctx context.Context, stage execution.Stage, reason execution.Reason, httpStatus int, err error) error {
	ev := execution.Failure(stage, reason, err)
	if ev.Reason == execution.ModelCatalogHTTPFailed && httpStatus != 0 {
		ev.HTTPStatus = httpStatus
	}
	result := errors.Join(err, execution.Record(ctx, ev))
	if reason == execution.SessionStorage && (errors.Is(err, siwc.ErrRevokedAfterStorageFailure) || errors.Is(err, siwc.ErrRevocationFailed)) {
		outcome := execution.Failed
		var revokeReason execution.Reason = execution.CleanupFailed
		if errors.Is(err, siwc.ErrRevokedAfterStorageFailure) {
			outcome, revokeReason = execution.Passed, ""
		}
		result = errors.Join(result, execution.Record(ctx, execution.Event{
			Stage: execution.SIWCRevocation, Outcome: outcome, Reason: revokeReason,
		}))
	}
	return result
}

func parsePlanAccessToken(token string) (time.Time, bool) {
	if strings.ContainsAny(token, " \r\n\t") {
		return time.Time{}, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	var claims struct {
		Issuer   string `json:"iss"`
		Audience string `json:"aud"`
		Client   string `json:"client_id"`
		Scope    string `json:"scope"`
		Expires  int64  `json:"exp"`
	}
	for _, part := range parts {
		if part == "" {
			return time.Time{}, false
		}
		if _, err := base64.RawURLEncoding.DecodeString(part); err != nil {
			return time.Time{}, false
		}
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(payload, &claims) != nil ||
		claims.Issuer != "https://auth.openai.com" || claims.Audience != subscriptionAudience ||
		!strings.HasPrefix(claims.Client, "oaiapp_") || len(claims.Client) <= len("oaiapp_") ||
		!slices.Contains(strings.Fields(claims.Scope), "chatgpt.tokens.use.direct") ||
		!slices.Contains(strings.Fields(claims.Scope), "resource.invoke") ||
		claims.Expires <= 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Expires, 0), true
}

type subscription struct {
	accessToken string
	tokenExp    time.Time
	localToken  string
	model       string
	target      string
	audit       io.Writer
	refresher   func(context.Context) (string, error)
	maxRequests int
	now         func() time.Time
	transport   http.RoundTripper // synthetic TLS fixture
}

// Keep the approved model's Responses Lite wire format and expose direct worker tools.
// Inference eligibility for this slug comes from the user's SIWC model list.
func subscriptionCatalogJSON(model string, native []byte) (string, error) {
	if err := validateSubscriptionModel(model); err != nil {
		return "", err
	}
	var bundled struct {
		Models []map[string]json.RawMessage `json:"models"`
	}
	if err := json.Unmarshal(native, &bundled); err != nil || len(bundled.Models) == 0 {
		return "", errors.New("Codex returned no bundled model metadata")
	}
	entry := map[string]any{
		"slug":                    model,
		"display_name":            model,
		"default_reasoning_level": "low",
		"supported_reasoning_levels": []map[string]string{{
			"effort":      "low",
			"description": "Supervised test",
		}},
		"shell_type":                      "shell_command",
		"visibility":                      "list",
		"supported_in_api":                true,
		"priority":                        1,
		"support_verbosity":               false,
		"tool_mode":                       "direct",
		"use_responses_lite":              true,
		"apply_patch_tool_type":           "freeform",
		"experimental_supported_tools":    []string{},
		"include_apps_usage_instructions": false,
		"model_messages": map[string]string{
			"instructions_template": "Complete the narrowly scoped task in the selected worker workspace using its direct tools. Keep the response brief.",
		},
	}
	// The schema requires a tool-output policy even for SIWC models whose
	// exact catalog entry is newer than the pinned binary. Use the bundled
	// default policy in that case, without inventing a context window.
	entry["truncation_policy"] = bundled.Models[0]["truncation_policy"]
	for _, candidate := range bundled.Models {
		var slug string
		_ = json.Unmarshal(candidate["slug"], &slug)
		if slug == model {
			for _, key := range []string{"truncation_policy", "context_window", "max_context_window",
				"auto_compact_token_limit", "effective_context_window_percent"} {
				if value, ok := candidate[key]; ok {
					entry[key] = value
				}
			}
			break
		}
	}
	if len(entry["truncation_policy"].(json.RawMessage)) == 0 {
		return "", errors.New("bundled Codex catalog omitted its tool output policy")
	}
	catalog := map[string]any{"models": []map[string]any{entry}}
	data, err := json.Marshal(catalog)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (s *subscription) writeProfile(home, baseURL, execAddr, token string, native []byte, reviewOnly bool) error {
	catalog, err := subscriptionCatalogJSON(s.model, native)
	if err != nil {
		return err
	}
	profile := profileConfig(s.model, subscriptionProvider)
	if reviewOnly {
		profile = strings.Replace(profile, `sandbox_mode = "workspace-write"`, `sandbox_mode = "read-only"`, 1)
	}
	config := "model_reasoning_effort = \"low\"\n" +
		profile + fmt.Sprintf(`
use_agent_identity = false
code_mode_only = false
image_generation = false
view_image = false
goals = false

[tools.experimental_request_user_input]
enabled = false

[features.code_mode_host]
enabled = false
disable_in_process_fallback = true

[model_providers.basecamp-subscription]
name = "Basecamp ChatGPT plan"
base_url = %q
env_key = "ACCESS_TOKEN"
wire_api = "responses"
supports_websockets = false
requires_openai_auth = false
`, baseURL+"/v1")
	return writeConfig(home, config, execAddr, token, catalog)
}

func (s *subscription) startInference(ctx context.Context) (*inference, string, func(), error) {
	if err := validateSubscriptionModel(s.model); err != nil {
		return nil, "", nil, err
	}
	transport := s.transport
	closeIdle := func() {}
	if transport == nil {
		// Go's HTTP/1 transport with a non-rewindable POST body keeps
		// upstream dispatches behind the inference accounting guard.
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		upstream := &http.Transport{
			DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:    10 * time.Second,
			MaxResponseHeaderBytes: 32 << 10,
			IdleConnTimeout:        30 * time.Second,
			Protocols:              protocols,
		}
		transport = upstream
		closeIdle = upstream.CloseIdleConnections
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", nil, err
	}
	addr := listener.Addr().String()
	localToken := s.localToken
	if localToken == "" {
		localToken = randomHex()
	}
	gate := &inference{
		host:        addr,
		path:        "/" + randomHex(),
		target:      s.target,
		model:       s.model,
		transport:   transport,
		observe:     ctx,
		localToken:  localToken,
		localBearer: "Bearer " + localToken,
		accessToken: s.accessToken,
		tokenExp:    s.tokenExp,
		refresher:   s.refresher,
		maxRequests: s.maxRequests,
		now:         s.now,
	}
	ctx, stop := context.WithCancel(ctx)
	server := &http.Server{
		Handler:           gate,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	done := make(chan struct{})
	go func() {
		_ = server.Serve(listener)
		close(done)
	}()
	return gate, "http://" + addr + gate.path, sync.OnceFunc(func() {
		stop()
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.Shutdown(cleanup); err != nil {
			_ = server.Close()
		}
		<-done
		closeIdle()
	}), nil
}
