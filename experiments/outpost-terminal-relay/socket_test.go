package relay

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func dialProbe(t *testing.T, socket, path, protocol string) *rexSocket {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	t.Cleanup(cancel)
	c, err := dialRex(ctx, socket, path, protocol)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func (c *rexSocket) send(t *testing.T, opcode byte, payload []byte) {
	t.Helper()
	if err := c.writeFrame(opcode, payload); err != nil {
		t.Fatal(err)
	}
}

func (c *rexSocket) receive(t *testing.T, opcode byte) []byte {
	t.Helper()
	message, err := c.readMessage(opcode)
	if err != nil {
		t.Fatal(err)
	}
	return message
}

func (c *rexSocket) call(t *testing.T, id, method string, payload map[string]string) json.RawMessage {
	t.Helper()
	if err := c.request(id, method, payload); err != nil {
		t.Fatal(err)
	}
	for {
		reply, err := readControl(c)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Type != "response" {
			continue
		}
		result, err := reply.result(id, method)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
}
