package relay

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// rexSocket is a WebSocket client for the pinned local Rex interfaces.
type rexSocket struct {
	io.ReadWriteCloser
	conn    net.Conn
	writeMu sync.Mutex
}

func dialRex(ctx context.Context, socket, path, protocol string) (*rexSocket, error) {
	var conn net.Conn
	transport := &http.Transport{
		MaxResponseHeaderBytes: 16 << 10,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var err error
			conn, err = (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
			return conn, err
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://rex"+path, nil)
	if err != nil {
		return nil, err
	}
	var seed [16]byte
	rand.Read(seed[:])
	key := base64.StdEncoding.EncodeToString(seed[:])
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Protocol", protocol)
	response, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	stream, ok := response.Body.(io.ReadWriteCloser)
	if !ok || response.StatusCode != http.StatusSwitchingProtocols ||
		response.Header.Get("Sec-WebSocket-Protocol") != protocol ||
		response.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(digest[:]) {
		response.Body.Close()
		return nil, fmt.Errorf("Rex WebSocket upgrade failed (HTTP %d)", response.StatusCode)
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetReadDeadline(deadline); err != nil {
			stream.Close()
			return nil, err
		}
	}
	return &rexSocket{ReadWriteCloser: stream, conn: conn}, nil
}

func (c *rexSocket) writeFrame(opcode byte, payload []byte) error {
	frame := []byte{0x80 | opcode}
	switch {
	case len(payload) < 126:
		frame = append(frame, 0x80|byte(len(payload)))
	case len(payload) <= 65535 && opcode < 8:
		frame = binary.BigEndian.AppendUint16(append(frame, 0x80|126), uint16(len(payload)))
	default:
		return errors.New("oversized WebSocket write")
	}
	var mask [4]byte
	rand.Read(mask[:])
	frame = append(frame, mask[:]...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	n, err := c.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func (c *rexSocket) readMessage(expected byte) ([]byte, error) {
	var message []byte
	fragmented := false
	for {
		var header [2]byte
		if _, err := io.ReadFull(c, header[:]); err != nil {
			return nil, err
		}
		final, opcode := header[0]&0x80 != 0, header[0]&0x0f
		if header[0]&0x70 != 0 || header[1]&0x80 != 0 {
			return nil, errors.New("unexpected WebSocket frame flags")
		}
		size := uint64(header[1])
		switch size {
		case 126:
			if _, err := io.ReadFull(c, header[:]); err != nil {
				return nil, err
			}
			size = uint64(binary.BigEndian.Uint16(header[:]))
		case 127:
			var extended [8]byte
			if _, err := io.ReadFull(c, extended[:]); err != nil {
				return nil, err
			}
			size = binary.BigEndian.Uint64(extended[:])
		}
		if opcode >= 8 {
			if size > 125 || !final || opcode > 10 {
				return nil, fmt.Errorf("unexpected WebSocket control frame %d", opcode)
			}
			control := make([]byte, int(size))
			if _, err := io.ReadFull(c, control); err != nil {
				return nil, err
			}
			if opcode == 8 {
				return nil, io.EOF
			}
			if opcode == 9 {
				if err := c.writeFrame(10, control); err != nil {
					return nil, err
				}
			}
			continue
		}
		maxSize := 256 << 10
		if expected == 2 {
			maxSize = 64 << 10
		}
		if size > uint64(maxSize-len(message)) {
			return nil, errors.New("oversized WebSocket message")
		}
		if (!fragmented && opcode != expected) || (fragmented && opcode != 0) {
			return nil, fmt.Errorf("unexpected WebSocket opcode %d", opcode)
		}
		start := len(message)
		message = append(message, make([]byte, int(size))...)
		if _, err := io.ReadFull(c, message[start:]); err != nil {
			return nil, err
		}
		if final {
			return message, nil
		}
		fragmented = true
	}
}

func (c *rexSocket) request(id, method string, payload any) error {
	request, err := json.Marshal(struct {
		Type    string `json:"type"`
		ID      string `json:"id"`
		Method  string `json:"method"`
		Payload any    `json:"payload"`
	}{"request", id, method, payload})
	if err != nil {
		return err
	}
	return c.writeFrame(1, request)
}

type controlReply struct {
	ID      string
	Type    string
	Payload json.RawMessage
	Error   json.RawMessage
}

func readControl(c *rexSocket) (controlReply, error) {
	var reply controlReply
	raw, err := c.readMessage(1)
	if err == nil {
		err = json.Unmarshal(raw, &reply)
	}
	return reply, err
}

func (r controlReply) result(id, method string) (json.RawMessage, error) {
	if r.ID != id || len(r.Payload) == 0 || (len(r.Error) != 0 && string(r.Error) != "null") {
		return nil, fmt.Errorf("Rex control call %s failed", method)
	}
	return r.Payload, nil
}
