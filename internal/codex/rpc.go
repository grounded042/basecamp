package codex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
)

type rpcMessage struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type rpc struct {
	cmd         *exec.Cmd
	input       *os.File
	messages    chan rpcMessage
	stop        chan struct{}
	readerDone  chan struct{}
	counter     int
	terminal    *rpcMessage
	final       *turnFinalResponse
	readErr     error
	stderr      io.WriteCloser
	terminalLog io.WriteCloser
	logCtx      context.Context
	usage       *usageTracker
	secrets     []string
}

func startRPC(ctx context.Context, cmd *exec.Cmd, secrets ...string) (*rpc, error) {
	child, input, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer child.Close()
	cmd.Stdin = child
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 3 * time.Second
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return nil, err
	}
	r := &rpc{cmd: cmd, input: input, messages: make(chan rpcMessage), stop: make(chan struct{}), readerDone: make(chan struct{}),
		logCtx: ctx, secrets: secrets}
	r.stderr = execution.DiagnosticWriter(ctx, "Codex stderr", secrets...)
	r.terminalLog = execution.DiagnosticWriter(ctx, "Worker terminal", secrets...)
	cmd.Stderr = r.stderr
	if err := cmd.Start(); err != nil {
		input.Close()
		output.Close()
		r.stderr.Close()
		return nil, err
	}
	go r.read(output)
	return r, nil
}

func (r *rpc) read(output io.Reader) {
	defer close(r.readerDone)
	defer close(r.messages)
	decoder := json.NewDecoder(output)
	for {
		var m rpcMessage
		if err := decoder.Decode(&m); err != nil {
			r.readErr = fmt.Errorf("decode app-server message at byte %d: %w", decoder.InputOffset(), err)
			return
		}
		switch m.Method {
		case "item/commandExecution/outputDelta", "item/fileChange/outputDelta":
			if r.terminalLog != nil {
				var delta struct {
					Delta string `json:"delta"`
				}
				if json.Unmarshal(m.Params, &delta) == nil {
					_, _ = io.WriteString(r.terminalLog, delta.Delta)
				}
			}
			continue
		case "item/agentMessage/delta":
			// Deltas have no phase and may split credentials across messages.
			// Observe the full text once the individual item completes.
			continue
		}
		select {
		case r.messages <- m:
		case <-r.stop:
			return
		}
	}
}

func (r *rpc) close() {
	close(r.stop)
	r.input.Close()
	// The dedicated process group contains the host wrapper and app-server.
	_ = syscall.Kill(-r.cmd.Process.Pid, syscall.SIGKILL)
	err := r.cmd.Wait()
	<-r.readerDone
	r.stderr.Close()
	r.terminalLog.Close()
	if err != nil {
		if status, ok := err.(*exec.ExitError); ok && status.ProcessState.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL {
			execution.Detail(r.logCtx, "Codex app-server", fmt.Sprintf("process group stopped during teardown (%v)", err))
		} else {
			execution.Detail(r.logCtx, "Codex app-server", err.Error())
		}
	}
}

func (r *rpc) send(ctx context.Context, method string, id int, params any) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return errors.New("app-server RPC has no deadline")
	}
	if err := r.input.SetWriteDeadline(deadline); err != nil {
		return err
	}
	m := map[string]any{"method": method}
	if id != 0 {
		m["id"] = id
	}
	if params != nil {
		m["params"] = params
	}
	if err := json.NewEncoder(r.input).Encode(m); err != nil {
		return fmt.Errorf("write app-server %s: %w", method, err)
	}
	return nil
}

func parseCodexRateLimitNotification(params json.RawMessage) *execution.ProviderRateLimits {
	type rpcWindow struct {
		UsedPercent       *float64 `json:"usedPercent"`
		WindowDurationMin *int64   `json:"windowDurationMins"`
		ResetsAt          *int64   `json:"resetsAt"`
	}
	var notice struct {
		RateLimits struct {
			LimitID              string     `json:"limitId"`
			LimitName            string     `json:"limitName"`
			PlanType             string     `json:"planType"`
			Primary              *rpcWindow `json:"primary"`
			Secondary            *rpcWindow `json:"secondary"`
			RateLimitReachedType string     `json:"rateLimitReachedType"`
			Credits              *struct {
				HasCredits bool   `json:"hasCredits"`
				Unlimited  bool   `json:"unlimited"`
				Balance    string `json:"balance"`
			} `json:"credits"`
		} `json:"rateLimits"`
	}
	if json.Unmarshal(params, &notice) != nil {
		return nil
	}
	src := notice.RateLimits
	toWindow := func(w *rpcWindow) *execution.RateLimitWindow {
		if w == nil || (w.UsedPercent == nil && w.WindowDurationMin == nil && w.ResetsAt == nil) {
			return nil
		}
		return &execution.RateLimitWindow{
			UsedPercent:   w.UsedPercent,
			WindowMinutes: w.WindowDurationMin,
			ResetsAt:      w.ResetsAt,
		}
	}
	rl := &execution.ProviderRateLimits{
		LimitID:              sanitizeSafeID(src.LimitID, 128),
		LimitName:            sanitizeSafeID(src.LimitName, 128),
		PlanType:             sanitizeSafeID(src.PlanType, 64),
		Primary:              toWindow(src.Primary),
		Secondary:            toWindow(src.Secondary),
		RateLimitReachedType: sanitizeSafeID(src.RateLimitReachedType, 128),
		UpdatedAt:            time.Now().UTC(),
	}
	if src.Credits != nil {
		rl.Credits = &execution.CreditsSnapshot{
			HasCredits: src.Credits.HasCredits,
			Unlimited:  src.Credits.Unlimited,
			Balance:    sanitizeSafeID(src.Credits.Balance, 64),
		}
	}
	if rl.Primary == nil && rl.Secondary == nil && rl.Credits == nil && rl.RateLimitReachedType == "" && rl.PlanType == "" {
		return nil
	}
	if !rl.Valid() {
		return nil
	}
	return rl
}

func (r *rpc) next(ctx context.Context) (rpcMessage, error) {
	select {
	case m, ok := <-r.messages:
		if ok && len(m.ID) == 0 {
			r.observeFinalResponse(m)
		}
		if ctx.Err() != nil {
			return rpcMessage{}, context.Cause(ctx)
		}
		if !ok {
			return rpcMessage{}, errors.Join(errors.New("app-server stream closed"), r.readErr)
		}
		if m.Method != "" && len(m.ID) != 0 {
			r.detail("Unsupported Codex server request", m.Method)
			return rpcMessage{}, errors.New("unexpected app-server request")
		}
		r.observe(m)
		return m, nil
	case <-ctx.Done():
		return rpcMessage{}, context.Cause(ctx)
	}
}

func (r *rpc) call(ctx context.Context, method string, params, result any) error {
	r.counter++
	id := r.counter
	if err := r.send(ctx, method, id, params); err != nil {
		return err
	}
	for {
		m, err := r.next(ctx)
		if err != nil {
			return fmt.Errorf("app-server %s: %w", method, err)
		}
		if m.Method == "turn/completed" {
			r.terminal = &m
		}
		if string(m.ID) != fmt.Sprint(id) {
			continue
		}
		if m.Error != nil {
			r.detail("Codex "+method, m.Error.Message)
			return fmt.Errorf("app-server rejected %s (RPC code %d)", method, m.Error.Code)
		}
		if result == nil {
			return nil
		}
		return json.Unmarshal(m.Result, result)
	}
}

type turn struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Error  *struct {
		Message           string `json:"message"`
		AdditionalDetails string `json:"additionalDetails"`
	} `json:"error"`
}

func (r *rpc) waitTurn(ctx context.Context, threadID, turnID string) error {
	for {
		var m rpcMessage
		if r.terminal != nil {
			m = *r.terminal
			r.terminal = nil
		} else {
			var err error
			m, err = r.next(ctx)
			if err != nil {
				return err
			}
		}
		if m.Method != "turn/completed" {
			continue
		}
		var completed struct {
			ThreadID string `json:"threadId"`
			Turn     turn   `json:"turn"`
		}
		if err := json.Unmarshal(m.Params, &completed); err != nil {
			return err
		}
		if completed.ThreadID != threadID || completed.Turn.ID != turnID {
			return errors.New("received terminal event for a different thread or turn")
		}
		r.final = nil
		if completed.Turn.Status != "completed" {
			if e := completed.Turn.Error; e != nil {
				r.detail("Codex turn", e.Message+"\n"+e.AdditionalDetails)
			}
			return fmt.Errorf("Codex turn ended with status %q", completed.Turn.Status)
		}
		return context.Cause(ctx)
	}
}

type turnFinalResponse struct {
	threadID, turnID string
	pending          map[string]string
	pendingBytes     int
}

func (r *rpc) observeFinalResponse(m rpcMessage) {
	final := r.final
	if final == nil || m.Method != "item/completed" {
		return
	}
	var notice struct {
		ThreadID string `json:"threadId"`
		TurnID   string `json:"turnId"`
		Item     struct {
			Type  string `json:"type"`
			Phase string `json:"phase"`
			Text  string `json:"text"`
		} `json:"item"`
	}
	if json.Unmarshal(m.Params, &notice) != nil || notice.ThreadID != final.threadID || notice.TurnID == "" ||
		notice.Item.Type != "agentMessage" || notice.Item.Phase != "final_answer" || strings.TrimSpace(notice.Item.Text) == "" {
		return
	}
	if final.turnID == "" {
		// Notifications can precede the turn/start reply. Wait for the
		// authoritative turn ID before recording any text.
		previous, exists := final.pending[notice.TurnID]
		size := final.pendingBytes - len(previous) + len(notice.Item.Text)
		if !exists {
			size += len(notice.TurnID)
		}
		if size <= execution.StateReserve {
			if final.pending == nil {
				final.pending = make(map[string]string)
			}
			final.pending[notice.TurnID] = notice.Item.Text
			final.pendingBytes = size
		}
		return
	}
	if notice.TurnID == final.turnID {
		execution.ReportAgentSummary(r.logCtx, notice.Item.Text, r.secrets...)
	}
}

func (r *rpc) bindFinalResponse(turnID string) {
	final := r.final
	final.turnID = turnID
	text := final.pending[turnID]
	final.pending, final.pendingBytes = nil, 0
	execution.ReportAgentSummary(r.logCtx, text, r.secrets...)
}

func (r *rpc) detail(source, message string) {
	if r.logCtx != nil {
		execution.Detail(r.logCtx, source, message, r.secrets...)
	}
}

func (r *rpc) observe(m rpcMessage) {
	if r.logCtx == nil {
		return
	}
	switch m.Method {
	case "thread/tokenUsage/updated":
		if r.usage == nil {
			return
		}
		var notice struct {
			TokenUsage struct {
				Total              codexTokenBreakdown `json:"total"`
				Last               codexTokenBreakdown `json:"last"`
				ModelContextWindow *int64              `json:"modelContextWindow"`
			} `json:"tokenUsage"`
		}
		if json.Unmarshal(m.Params, &notice) == nil {
			r.usage.recordCodexTokenUsage(r.logCtx, notice.TokenUsage.Total, notice.TokenUsage.Last, notice.TokenUsage.ModelContextWindow)
		}
	case "account/rateLimits/updated":
		if r.usage == nil {
			return
		}
		if rl := parseCodexRateLimitNotification(m.Params); rl != nil {
			r.usage.recordRateLimits(r.logCtx, rl)
		}
	case "error":
		var notice struct {
			Error struct {
				Message           string `json:"message"`
				AdditionalDetails string `json:"additionalDetails"`
			} `json:"error"`
		}
		if json.Unmarshal(m.Params, &notice) == nil {
			r.detail("Codex notification", notice.Error.Message+"\n"+notice.Error.AdditionalDetails)
		}
	case "turn/plan/updated":
		var notice struct {
			Explanation string `json:"explanation"`
			Plan        []struct {
				Step   string `json:"step"`
				Status string `json:"status"`
			} `json:"plan"`
		}
		if json.Unmarshal(m.Params, &notice) != nil {
			return
		}
		parts := []string{}
		if strings.TrimSpace(notice.Explanation) != "" {
			parts = append(parts, notice.Explanation)
		}
		for _, step := range notice.Plan {
			if strings.TrimSpace(step.Step) == "" {
				continue
			}
			switch step.Status {
			case "completed":
				parts = append(parts, "completed: "+step.Step)
			case "inProgress":
				parts = append(parts, "in progress: "+step.Step)
			case "pending":
				parts = append(parts, "pending: "+step.Step)
			}
		}
		execution.ProgressText(r.logCtx, "Codex plan", strings.Join(parts, " | "), r.secrets...)
	case "item/started", "item/completed":
		var notice struct {
			Item struct {
				Type             string     `json:"type"`
				Phase            string     `json:"phase"`
				Text             string     `json:"text"`
				Status           string     `json:"status"`
				ExitCode         *int       `json:"exitCode"`
				AggregatedOutput string     `json:"aggregatedOutput"`
				Changes          []struct{} `json:"changes"`
				CommandActions   []struct {
					Type string `json:"type"`
				} `json:"commandActions"`
			} `json:"item"`
		}
		if json.Unmarshal(m.Params, &notice) != nil {
			return
		}
		start := m.Method == "item/started"
		switch notice.Item.Type {
		case "agentMessage":
			if !start && notice.Item.Phase == "commentary" {
				execution.ProgressText(r.logCtx, "Codex commentary", notice.Item.Text, r.secrets...)
			}
		case "commandExecution":
			action := "Worker command"
			if len(notice.Item.CommandActions) == 1 {
				switch notice.Item.CommandActions[0].Type {
				case "read":
					action = "Worker file read"
				case "search":
					action = "Worker search"
				case "listFiles":
					action = "Worker file listing"
				}
			}
			if start {
				execution.Progress(r.logCtx, action+" started.")
			} else if notice.Item.ExitCode != nil {
				execution.Progress(r.logCtx, fmt.Sprintf("%s exited with code %d.", action, *notice.Item.ExitCode))
				if *notice.Item.ExitCode != 0 {
					r.detail("Failed worker command output", notice.Item.AggregatedOutput)
				}
			} else {
				execution.Progress(r.logCtx, action+" ended without an exit code.")
			}
		case "fileChange":
			if !start {
				if notice.Item.Status == "failed" || notice.Item.Status == "declined" {
					execution.Progress(r.logCtx, "A Codex file change failed.")
				} else {
					execution.Progress(r.logCtx, fmt.Sprintf("Codex finished a change affecting %d file(s).", len(notice.Item.Changes)))
				}
			}
		case "plan":
			if !start {
				execution.ProgressText(r.logCtx, "Codex plan", notice.Item.Text, r.secrets...)
			}
		case "contextCompaction":
			if !start {
				execution.Progress(r.logCtx, "Codex compacted its context.")
				if r.usage != nil {
					r.usage.recordCompaction(r.logCtx)
				}
			}
		}
	}
}
