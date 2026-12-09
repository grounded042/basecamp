package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/grounded042/basecamp/internal/secretstore"
)

// Diagnostics are best-effort, owner-private and limited to 64 KiB per job.
// They never consume the durable state or inference accounting budget.
const diagnosticBytes = 64 << 10

func (s *server) diagnosticPath(id string) string {
	return filepath.Join(s.dir, "job-"+id+".log")
}

func (s *server) readDiagnostics(id string) ([]byte, error) {
	if filepath.Base(id) != id {
		return nil, errors.New("invalid job log name")
	}
	f, err := openPrivate(s.diagnosticPath(id), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := secretstore.CheckNoACLFD(f.Fd()); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(f, diagnosticBytes))
}

func (s *server) appendDiagnostic(id, message string) error {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	data, err := s.readDiagnostics(id)
	if err != nil {
		return err
	}
	const maxDetail = 8 << 10
	if len(message) > maxDetail {
		message = message[:maxDetail/4] + "\n[diagnostic shortened]\n" + message[len(message)-3*maxDetail/4:]
	}
	record, err := json.Marshal(Event{Time: now(), Message: message, Diagnostic: true})
	if err != nil {
		return err
	}
	for len(data)+len(record)+1 > diagnosticBytes {
		_, data, _ = bytes.Cut(data, []byte{'\n'})
	}
	f, err := os.CreateTemp(s.dir, ".job-log-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := secretstore.CheckNoACLFD(f.Fd()); err != nil {
		return errors.Join(err, f.Close())
	}
	_, err = f.Write(append(append(data, record...), '\n'))
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), s.diagnosticPath(id))
}

func (s *server) jobLogs(j Job) []Event {
	data, err := s.readDiagnostics(j.ID)
	events := slices.Clone(j.Events)
	if err != nil {
		return append(events, Event{Time: now(), Message: "Saved diagnostics could not be read.", Diagnostic: true})
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	for {
		var e Event
		if err := decoder.Decode(&e); err != nil {
			break
		}
		events = append(events, e)
	}
	slices.SortStableFunc(events, func(a, b Event) int { return a.Time.Compare(b.Time) })
	return events
}
