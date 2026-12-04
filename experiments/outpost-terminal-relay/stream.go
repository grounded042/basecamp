package relay

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	maxSnapshot = 256 << 10
	maxOutput   = 64 << 10
	maxAPC      = 4 << 10

	frameSnapshot = 1
	frameOutput   = 2
	frameGrid     = 3
)

var apcEnd = []byte("\x1b\\")

type grid struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

func (g grid) valid() bool { return g.Cols >= 1 && g.Cols <= 240 && g.Rows >= 1 && g.Rows <= 120 }

func (g grid) appendTo(b []byte) []byte {
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, g.Cols), g.Rows)
}

type frame struct {
	kind byte
	body []byte
}

type terminalStream struct {
	read    func() ([]byte, error)
	marker  []byte
	pending []byte
}

func newTerminalStream(nonce uint64, read func() ([]byte, error)) *terminalStream {
	return &terminalStream{read: read, marker: fmt.Appendf(nil, "\x1b_rex1;%d;", nonce)}
}

func (s *terminalStream) fill() error {
	chunk, err := s.read()
	if err != nil {
		return err
	}
	if len(chunk) == 0 || len(chunk) > maxOutput {
		return errors.New("invalid Rex stream chunk size")
	}
	s.pending = append(s.pending, chunk...)
	return nil
}

func (s *terminalStream) initial() (frame, error) {
	for {
		if cut := bytes.Index(s.pending, s.marker); cut >= 0 {
			snapshot := s.pending[:cut]
			if cut < 10 || cut > maxSnapshot || !bytes.HasPrefix(snapshot, []byte("GHOSTSNP\x01\x00")) {
				return frame{}, errors.New("invalid or oversized GHOSTSNP v1 snapshot")
			}
			s.pending = s.pending[cut:]
			message, err := s.control()
			if err != nil {
				return frame{}, err
			}
			if message.Type != "resize" || !message.Grid.valid() {
				return frame{}, errors.New("expected a bounded initial Rex grid")
			}
			return frame{frameSnapshot, append(message.Grid.appendTo(make([]byte, 0, cut+4)), snapshot...)}, nil
		}
		if len(s.pending) >= maxSnapshot+len(s.marker) {
			return frame{}, errors.New("Rex snapshot exceeds limit")
		}
		if err := s.fill(); err != nil {
			return frame{}, err
		}
	}
}

type streamControl struct {
	Type string
	Grid grid
}

func (s *terminalStream) control() (streamControl, error) {
	for {
		body := s.pending[len(s.marker):]
		if cut := bytes.Index(body, apcEnd); cut >= 0 && cut <= maxAPC {
			var fields struct {
				Type string `json:"type"`
				grid
			}
			if err := json.Unmarshal(body[:cut], &fields); err != nil {
				return streamControl{}, errors.New("invalid Rex stream control")
			}
			s.pending = body[cut+len(apcEnd):]
			return streamControl{fields.Type, fields.grid}, nil
		}
		if len(body) > maxAPC+1 {
			return streamControl{}, errors.New("oversized Rex stream control")
		}
		if err := s.fill(); err != nil {
			return streamControl{}, err
		}
	}
}

func (s *terminalStream) next() (frame, error) {
	for {
		cut := bytes.Index(s.pending, s.marker)
		if cut == 0 {
			message, err := s.control()
			if err != nil {
				return frame{}, err
			}
			switch message.Type {
			case "resize":
				if !message.Grid.valid() {
					return frame{}, errors.New("invalid Rex grid")
				}
				return frame{frameGrid, message.Grid.appendTo(nil)}, nil
			case "child_exited":
				return frame{}, io.EOF
			}
			continue
		}
		if cut < 0 {
			cut = len(s.pending)
			// Keep a possible control marker split across upstream messages.
			for n := min(len(s.marker)-1, cut); n > 0; n-- {
				if bytes.HasSuffix(s.pending, s.marker[:n]) {
					cut -= n
					break
				}
			}
		}
		if cut > 0 {
			cut = min(cut, maxOutput)
			body := s.pending[:cut]
			s.pending = s.pending[cut:]
			return frame{frameOutput, body}, nil
		}
		if err := s.fill(); err != nil {
			return frame{}, err
		}
	}
}
