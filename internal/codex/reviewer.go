package codex

import (
	"encoding/json"
	"errors"
	"strings"
)

// Only a completed agent message from the selected turn is an artifact.
// Terminal output, patches, and tool notifications cannot supply findings.
type reviewMessage struct {
	thread, expectedTurn, turn, text string
}

func (r *reviewMessage) observe(m rpcMessage) {
	if m.Method != "item/completed" || r.thread == "" {
		return
	}
	var params struct {
		ThreadID string `json:"threadId"`
		TurnID   string `json:"turnId"`
		Item     struct {
			Type  string `json:"type"`
			Phase string `json:"phase"`
			Text  string `json:"text"`
		} `json:"item"`
	}
	if json.Unmarshal(m.Params, &params) != nil || params.ThreadID != r.thread || params.TurnID == "" ||
		(r.expectedTurn != "" && params.TurnID != r.expectedTurn) || params.Item.Type != "agentMessage" ||
		(params.Item.Phase != "" && params.Item.Phase != "final_answer") {
		return
	}
	r.turn, r.text = params.TurnID, ""
	if len(params.Item.Text) <= 8192 {
		r.text = params.Item.Text
	}
}

func (r *reviewMessage) validate(secrets []string) error {
	if r.text == "" || r.turn != r.expectedTurn {
		return errors.New("missing bounded reviewer final message")
	}
	// Check both the raw message and decoded JSON string tokens, since a
	// capability can appear inside a JSON Unicode escape sequence.
	containsSecret := func(s string) bool {
		for _, secret := range secrets {
			if secret != "" && strings.Contains(s, secret) {
				return true
			}
		}
		return false
	}
	errSecret := errors.New("reviewer output contains an executor or relay capability")
	if containsSecret(r.text) {
		return errSecret
	}
	d := json.NewDecoder(strings.NewReader(r.text))
	for {
		token, err := d.Token()
		if err != nil {
			break // Structured findings validation handles malformed JSON.
		}
		if s, ok := token.(string); ok && containsSecret(s) {
			return errSecret
		}
	}
	return nil
}
