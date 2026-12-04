package relay

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const terminalProtocol = "rex.data.terminal.v1"

type target struct {
	socket, session, block string
}

type rexTerminal struct {
	target
	control, data *rexSocket
	stream        *terminalStream
	replies       chan controlReply
	closed        chan struct{}
}

func attachRex(ctx context.Context, dst target) (_ *rexTerminal, initial frame, err error) {
	r := &rexTerminal{target: dst, replies: make(chan controlReply, 1), closed: make(chan struct{})}
	defer func() {
		if err != nil {
			r.close()
		}
	}()
	r.control, err = dialRex(ctx, dst.socket, "/api/control", "rex.control.v1")
	if err != nil {
		return nil, initial, err
	}
	if err = r.control.writeFrame(1, []byte(`{"type":"hello","api_revision":31,"api_min_revision":31}`)); err != nil {
		return nil, initial, err
	}
	raw, err := r.control.readMessage(1)
	var greeting struct {
		Type     string
		Revision int `json:"api_revision"`
	}
	if err != nil || json.Unmarshal(raw, &greeting) != nil || greeting.Type != "welcome" || greeting.Revision != 31 {
		return nil, initial, errors.New("expected Rex revision 31 welcome")
	}
	if err = r.control.conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, initial, err
	}
	go r.readReplies()
	if _, err = r.call(ctx, "session.attach", map[string]string{"session_id": dst.session}); err != nil {
		return nil, initial, err
	}
	if _, err = r.call(ctx, "session.own_block", map[string]any{
		"session_id": dst.session, "block_ids": []string{dst.block}, "mode": "request",
	}); err != nil {
		return nil, initial, err
	}

	reply, err := r.call(ctx, "data.connect", map[string]string{
		"session_id": dst.session, "block_id": dst.block,
		"data_ref_id": "terminal", "subprotocol": terminalProtocol,
	})
	if err != nil {
		return nil, initial, err
	}
	var grant struct{ Ticket string }
	if json.Unmarshal(reply, &grant) != nil {
		return nil, initial, errors.New("invalid Rex ticket response")
	}
	ticket, err := base64.RawURLEncoding.DecodeString(grant.Ticket)
	if err != nil || len(ticket) != 16 {
		return nil, initial, errors.New("invalid Rex ticket")
	}
	r.data, err = dialRex(ctx, dst.socket, "/api/data", terminalProtocol)
	if err != nil {
		return nil, initial, err
	}
	if err = r.data.writeFrame(2, append([]byte{1}, ticket...)); err != nil {
		return nil, initial, err
	}
	welcome, err := r.data.readMessage(2)
	if err != nil || len(welcome) != 32 || welcome[0] != 0x81 {
		return nil, initial, errors.New("expected Rex terminal data welcome")
	}
	nonce := binary.LittleEndian.Uint64(welcome[24:])
	if nonce == 0 {
		return nil, initial, errors.New("invalid Rex channel nonce")
	}
	r.stream = newTerminalStream(nonce, func() ([]byte, error) { return r.data.readMessage(2) })
	initial, err = r.stream.initial()
	if err != nil {
		return nil, initial, err
	}
	if err = r.data.conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, initial, err
	}
	return r, initial, nil
}

func (r *rexTerminal) readReplies() {
	defer close(r.closed)
	for {
		reply, err := readControl(r.control)
		if err != nil {
			return
		}
		if reply.Type == "response" {
			select {
			case r.replies <- reply:
			default:
				return
			}
		}
	}
}

// The attachment setup and the HTTP command slot serialize calls.
func (r *rexTerminal) call(ctx context.Context, method string, payload any) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := r.control.request(method, method, payload); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.closed:
		return nil, io.EOF
	case reply := <-r.replies:
		return reply.result(method, method)
	}
}

func (r *rexTerminal) command(ctx context.Context, method string, args any) (json.RawMessage, error) {
	return r.call(ctx, "com.superlogical.terminal."+method, map[string]any{
		"session_id": r.session, "block_id": r.block, "args": args,
	})
}

func (r *rexTerminal) close() {
	// A normal close releases ownership and avoids retaining a resumable
	// control client. Neither closing the sockets nor releasing it ends the PTY.
	if r.control != nil {
		_ = r.control.writeFrame(8, []byte{0x03, 0xe8})
		r.control.Close()
	}
	if r.data != nil {
		r.data.Close()
	}
}
