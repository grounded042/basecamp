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
	"time"
)

const (
	subscriptionProvider    = "basecamp-subscription"
	subscriptionURL         = "https://api.openai.com/v1/responses"
	subscriptionAudience    = "https://api.openai.com/v1"
	subscriptionTokenEnv    = "ACCESS_TOKEN"
	subscriptionTurnTimeout = 45 * time.Second
	SubscriptionJobTimeout  = 3 * time.Minute
)

var subscriptionModelPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,199}$`)

func validateSubscriptionModel(model string) error {
	if !subscriptionModelPattern.MatchString(model) {
		return errors.New("subscription mode requires a valid approved model identifier")
	}
	return nil
}

// NewSubscription reads one app-issued SIWC access token from a private pipe
// and binds Codex configuration, model catalog, and the inference request guard
// to the explicitly approved model identifier. The trusted OAuth client owns
// issuance and revocation. OpenAI verifies the access token, while this local
// preflight rejects the wrong credential type.
func NewSubscription(binary, model string, input io.Reader, audit io.Writer) (Agent, error) {
	if err := validateSubscriptionModel(model); err != nil {
		return Agent{}, err
	}
	const maxToken = 8 << 10
	token, err := io.ReadAll(io.LimitReader(input, maxToken+1))
	if err != nil || len(token) > maxToken {
		return Agent{}, errors.New("cannot read a bounded SIWC access token")
	}
	value := strings.TrimSpace(string(token))
	if !isPlanAccessToken(value, time.Now()) {
		return Agent{}, errors.New("a fresh app-issued Sign in with ChatGPT access token is required")
	}
	return Agent{Binary: binary, subscription: &subscription{
		accessToken: value, model: model, target: subscriptionURL, audit: audit,
	}}, nil
}

func isPlanAccessToken(token string, now time.Time) bool {
	if strings.ContainsAny(token, " \r\n\t") {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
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
			return false
		}
		if _, err := base64.RawURLEncoding.DecodeString(part); err != nil {
			return false
		}
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	return json.Unmarshal(payload, &claims) == nil &&
		claims.Issuer == "https://auth.openai.com" && claims.Audience == subscriptionAudience &&
		strings.HasPrefix(claims.Client, "oaiapp_") && len(claims.Client) > len("oaiapp_") &&
		slices.Contains(strings.Fields(claims.Scope), "chatgpt.tokens.use.direct") &&
		slices.Contains(strings.Fields(claims.Scope), "resource.invoke") &&
		claims.Expires > now.Add(SubscriptionJobTimeout).Unix()
}

type subscription struct {
	accessToken string
	model       string
	target      string
	audit       io.Writer
	transport   http.RoundTripper // synthetic TLS fixture
}

// Keep the approved model's Responses Lite wire format and expose direct worker tools.
// Inference eligibility for this slug comes from the user's SIWC model list.
func subscriptionCatalogJSON(model string) (string, error) {
	if err := validateSubscriptionModel(model); err != nil {
		return "", err
	}
	catalog := map[string]any{
		"models": []map[string]any{{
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
			"truncation_policy":               map[string]any{"mode": "tokens", "limit": 2000},
			"context_window":                  32000,
			"experimental_supported_tools":    []string{},
			"include_apps_usage_instructions": false,
			"model_messages": map[string]string{
				"instructions_template": "Complete the narrowly scoped task in the selected worker workspace using its direct tools. Keep the response brief.",
			},
		}},
	}
	data, err := json.Marshal(catalog)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (s *subscription) writeProfile(home, baseURL, execAddr, token string) error {
	catalog, err := subscriptionCatalogJSON(s.model)
	if err != nil {
		return err
	}
	config := "model_reasoning_effort = \"low\"\n" +
		profileConfig(s.model, subscriptionProvider) + fmt.Sprintf(`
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
request_max_retries = 0
stream_max_retries = 0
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
	if transport == nil {
		transport = &http.Transport{
			DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  20 * time.Second,
			MaxResponseHeaderBytes: 32 << 10,
			DisableKeepAlives:      true,
			DisableCompression:     true,
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", nil, err
	}
	addr := listener.Addr().String()
	gate := &inference{
		host: addr, path: "/" + randomHex(), target: s.target, model: s.model, transport: transport, observe: ctx, bearer: "Bearer " + s.accessToken,
	}
	ctx, stop := context.WithCancel(ctx)
	server := &http.Server{
		Handler:           gate,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second,
		WriteTimeout: subscriptionTurnTimeout, MaxHeaderBytes: 16 << 10,
	}
	done := make(chan struct{})
	go func() {
		_ = server.Serve(listener)
		close(done)
	}()
	return gate, "http://" + addr + gate.path, func() {
		stop()
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.Shutdown(cleanup); err != nil {
			_ = server.Close()
		}
		<-done
	}, nil
}
