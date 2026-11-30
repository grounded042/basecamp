package codex

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

const maxSIWCPrefix = 16 << 10

var errMalformedSIWCStream = errors.New("malformed headerless subscription stream")

type siwcEvent struct {
	Type     string `json:"type"`
	Response struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	} `json:"response"`
}

type headerlessSIWCStream struct {
	source *io.LimitedReader
	reader *bufio.Reader
	prefix []byte
	id     string
}

func readSIWCPrefix(body io.Reader) (*headerlessSIWCStream, error) {
	source := &io.LimitedReader{R: body, N: maxSIWCPrefix}
	stream := &headerlessSIWCStream{source: source, reader: bufio.NewReader(source)}
	for {
		record, event, err := readSIWCEvent(stream.reader)
		if err != nil {
			return nil, errors.New("headerless subscription response lacks a valid opening event within the prefix limit")
		}
		stream.prefix = append(stream.prefix, record...)
		if event.Type == "" {
			continue
		}
		if event.Type != "response.created" || strings.TrimSpace(event.Response.ID) == "" {
			return nil, errMalformedSIWCStream
		}
		stream.id = event.Response.ID
		// The extra byte detects a response that exceeds the existing output cap.
		source.N += maxInferenceOutput - maxSIWCPrefix + 1
		return stream, nil
	}
}

func (s *headerlessSIWCStream) stream(w io.Writer) error {
	if _, err := w.Write(s.prefix); err != nil {
		return errors.New("subscription response interrupted")
	}
	// Hold the terminal event until the upstream stream has ended cleanly.
	// Codex can otherwise act on completion before a later error is detected.
	var terminal []byte
	for {
		record, event, err := readSIWCEvent(s.reader)
		if s.source.N == 0 {
			return errors.New("subscription response exceeded limit")
		}
		if err == io.EOF && terminal != nil {
			if _, err := w.Write(terminal); err != nil {
				return errors.New("subscription response interrupted")
			}
			return nil
		}
		if err != nil {
			if err == errMalformedSIWCStream {
				return err
			}
			return errors.New("headerless subscription stream ended before clean completion")
		}

		if terminal != nil {
			if event.Type != "" {
				return errMalformedSIWCStream
			}
			terminal = append(terminal, record...)
			continue
		}
		switch event.Type {
		case "response.completed":
			if event.Response.ID != s.id || (event.Response.Status != "" && event.Response.Status != "completed") {
				return errMalformedSIWCStream
			}
			terminal = record
		case "response.failed", "response.incomplete", "error":
			return errors.New("headerless subscription stream reported failure or incompletion")
		case "response.created":
			return errMalformedSIWCStream
		default:
			if _, err := w.Write(record); err != nil {
				return errors.New("subscription response interrupted")
			}
		}
	}
}

// Read one blank-line-delimited SSE record, preserving the bytes sent by the
// provider. The caller bounds the reader across the prefix and the full stream.
func readSIWCEvent(r *bufio.Reader) ([]byte, siwcEvent, error) {
	var event siwcEvent
	var record, data []byte
	var name string
	var hasData bool
	for {
		raw, err := r.ReadBytes('\n')
		if err != nil {
			if err == io.EOF && len(record)+len(raw) != 0 {
				err = io.ErrUnexpectedEOF
			}
			return nil, event, err
		}
		record = append(record, raw...)
		line := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
		if !utf8.Valid(line) || bytes.ContainsRune(line, '\r') {
			return nil, event, errMalformedSIWCStream
		}
		if len(line) == 0 {
			break
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(field) {
		case "": // SSE comment
		case "event":
			if name != "" || len(value) == 0 {
				return nil, event, errMalformedSIWCStream
			}
			name = string(value)
		case "data":
			if hasData {
				data = append(data, '\n')
			}
			hasData = true
			data = append(data, value...)
		default:
			return nil, event, errMalformedSIWCStream
		}
	}
	if !hasData && name == "" {
		return record, event, nil
	}
	if json.Unmarshal(data, &event) != nil ||
		(event.Type != "error" && (!strings.HasPrefix(event.Type, "response.") || len(event.Type) == len("response."))) ||
		(name != "" && name != event.Type) {
		return nil, event, errMalformedSIWCStream
	}
	return record, event, nil
}
