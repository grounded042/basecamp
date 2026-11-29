package codex

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
)

type rpcMessage struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *struct {
		Code int `json:"code"`
	} `json:"error,omitempty"`
}

type rpc struct {
	cmd        *exec.Cmd
	input      *os.File
	messages   chan rpcMessage
	stop       chan struct{}
	readerDone chan struct{}
	counter    int
	terminal   *rpcMessage
}

func startRPC(cmd *exec.Cmd) (*rpc, error) {
	child, input, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer child.Close()
	cmd.Stdin = child
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		input.Close()
		output.Close()
		return nil, err
	}
	r := &rpc{cmd: cmd, input: input, messages: make(chan rpcMessage, 16), stop: make(chan struct{}), readerDone: make(chan struct{})}
	go r.read(output)
	return r, nil
}

func (r *rpc) read(output io.Reader) {
	defer close(r.readerDone)
	defer close(r.messages)
	scanner := bufio.NewScanner(output)
	scanner.Buffer(make([]byte, 8192), 2<<20)
	for scanner.Scan() {
		var m rpcMessage
		if err := json.Unmarshal(scanner.Bytes(), &m); err != nil {
			return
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
	_ = r.cmd.Wait()
	<-r.readerDone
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

func (r *rpc) next(ctx context.Context) (rpcMessage, error) {
	select {
	case m, ok := <-r.messages:
		if ctx.Err() != nil {
			return rpcMessage{}, context.Cause(ctx)
		}
		if !ok {
			return rpcMessage{}, errors.New("app-server stream closed")
		}
		if m.Method != "" && len(m.ID) != 0 {
			return rpcMessage{}, errors.New("unexpected app-server request")
		}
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
			if r.terminal != nil {
				return errors.New("multiple terminal turn events")
			}
			r.terminal = &m
		}
		if string(m.ID) != fmt.Sprint(id) {
			continue
		}
		if m.Error != nil {
			return fmt.Errorf("app-server rejected %s (RPC code %d)", method, m.Error.Code)
		}
		if len(m.Result) == 0 {
			return errors.New("app-server response has no result")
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
		if completed.Turn.Status != "completed" {
			return errors.New("Codex turn did not complete successfully")
		}
		return context.Cause(ctx)
	}
}
