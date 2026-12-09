package codex

import (
	"strings"
	"testing"
)

func TestReviewMessageIsolation(t *testing.T) {
	payload := []byte(`{"threadId":"thread","turnId":"turn","item":{"type":"agentMessage","phase":"final_answer","text":"findings"}}`)
	r := reviewMessage{thread: "thread", expectedTurn: "turn"}
	r.observe(rpcMessage{Method: "item/agentMessage/delta", Params: payload})
	r.observe(rpcMessage{Method: "item/completed", Params: []byte(`{"threadId":"thread","turnId":"turn","item":{"type":"commandExecution","text":"forged"}}`)})
	if err := r.validate(nil); err == nil {
		t.Fatal("accepted tool content as reviewer output")
	}
	r.expectedTurn = "other"
	r.observe(rpcMessage{Method: "item/completed", Params: payload})
	if err := r.validate(nil); err == nil {
		t.Fatal("accepted a message from another turn")
	}
	r.expectedTurn = "turn"
	r.observe(rpcMessage{Method: "item/completed", Params: payload})
	if err := r.validate(nil); err != nil || r.text != "findings" {
		t.Fatalf("completed message = %q, %v", r.text, err)
	}
	if err := r.validate([]string{"findings"}); err == nil {
		t.Fatal("accepted a message containing a transport capability")
	}
	r.text = `{"findings":"\u0073ecret"}`
	if err := r.validate([]string{"secret"}); err == nil {
		t.Fatal("accepted a JSON-escaped transport capability")
	}
}

func TestReviewRequiresReadOnlyThread(t *testing.T) {
	for _, honor := range []bool{false, true} {
		app, cleanup := startSyntheticRPC(t, func(messages chan<- rpcMessage) {
			messages <- rpcMessage{Method: "item/completed", Params: []byte(`{"threadId":"thr_1","turnId":"turn_1","item":{"type":"agentMessage","phase":"final_answer","text":"{\"findings\":[]}"}}`)}
			messages <- rpcMessage{Method: "turn/completed", Params: []byte(`{"threadId":"thr_1","turn":{"id":"turn_1","status":"completed"}}`)}
		}, nil, honor)
		app.review = &reviewMessage{}
		ready := false
		err := runTurn(t.Context(), app, "review", 0, func() error { ready = true; return nil })
		cleanup()
		if !honor && (ready || err == nil || !strings.Contains(err.Error(), "read-only reviewer thread")) {
			t.Fatalf("writable configuration was not rejected before the turn: %v", err)
		}
		if honor && (!ready || err != nil || app.review.text != `{"findings":[]}`) {
			t.Fatalf("read-only turn did not complete: %v", err)
		}
	}
}
