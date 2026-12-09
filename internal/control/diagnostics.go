package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/secretstore"
)

func (s *server) diagnosticPath(id string) string {
	return filepath.Join(s.dir, "job-"+id+".log")
}

func (s *server) appendDiagnostic(id string, event Event) error {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if filepath.Base(id) != id {
		return errors.New("invalid job log name")
	}
	record, err := json.Marshal(event)
	if err != nil {
		return err
	}
	record = append(record, '\n')
	if err := s.makeLogSpace(id, int64(len(record))); err != nil {
		return err
	}
	f, err := openPrivate(s.diagnosticPath(id), os.O_WRONLY|os.O_CREATE|os.O_APPEND)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := secretstore.CheckNoACLFD(f.Fd()); err != nil {
		return err
	}
	_, err = f.Write(record)
	return err
}

// Keep logs while there is room for an atomic control snapshot. Under
// pressure, evict the oldest completed job logs before rotating this log.
func (s *server) makeLogSpace(id string, next int64) error {
	var fs syscall.Statfs_t
	free := func() (bool, error) {
		if err := syscall.Statfs(s.dir, &fs); err != nil {
			return false, err
		}
		return int64(fs.Bavail)*int64(fs.Bsize) >= maxState+next, nil
	}
	if enough, err := free(); enough || err != nil {
		return err
	}
	files, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	var logs []os.FileInfo
	current := filepath.Base(s.diagnosticPath(id))
	for _, file := range files {
		if file.Name() != current && strings.HasPrefix(file.Name(), "job-") && strings.HasSuffix(file.Name(), ".log") &&
			file.Type().IsRegular() {
			if info, err := file.Info(); err == nil {
				logs = append(logs, info)
			}
		}
	}
	slices.SortFunc(logs, func(a, b os.FileInfo) int { return a.ModTime().Compare(b.ModTime()) })
	for _, log := range logs {
		_ = os.Remove(filepath.Join(s.dir, log.Name()))
		if enough, err := free(); enough || err != nil {
			return err
		}
	}
	_ = os.Remove(s.diagnosticPath(id))
	if enough, err := free(); enough || err != nil {
		return err
	}
	return errors.New("job log storage is needed for control state")
}

func (s *server) jobLogs(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	jobID := r.PathValue("job")
	job, exists := s.state.Jobs[jobID]
	s.mu.Unlock()
	if !exists || job.Project != r.PathValue("project") {
		reply(w, nil, jobNotFoundError(r.PathValue("project"), jobID))
		return
	}
	// The log is a potentially large response on the private socket.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "application/json")
	_ = s.writeJobLogs(r.Context(), w, job)
}

func (s *server) writeJobLogs(ctx context.Context, out io.Writer, job Job) error {
	path := s.diagnosticPath(job.ID)
	file, err := openPrivate(path, os.O_RDONLY)
	events := slices.Clone(job.Events)
	var decoder *json.Decoder
	switch {
	case err == nil:
		defer file.Close()
		if err = secretstore.CheckNoACLFD(file.Fd()); err == nil {
			decoder = json.NewDecoder(file)
		}
	case errors.Is(err, os.ErrNotExist):
		err = nil
	}
	if err != nil {
		events = append(events, Event{Time: now(), Message: "Saved diagnostics could not be read.", Diagnostic: true})
	}
	slices.SortStableFunc(events, func(a, b Event) int { return a.Time.Compare(b.Time) })
	if _, err := io.WriteString(out, "["); err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	first := true
	emit := func(e Event) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !first {
			if _, err := io.WriteString(out, ","); err != nil {
				return err
			}
		}
		first = false
		return enc.Encode(e)
	}
	for decoder != nil {
		var log Event
		if err := decoder.Decode(&log); err != nil {
			break
		}
		for len(events) > 0 && events[0].Time.Before(log.Time) {
			if err := emit(events[0]); err != nil {
				return err
			}
			events = events[1:]
		}
		if len(events) != 0 && events[0].Time.Equal(log.Time) && events[0].Message == log.Message {
			events = events[1:]
		}
		if err := emit(log); err != nil {
			return err
		}
	}
	for _, event := range events {
		if err := emit(event); err != nil {
			return err
		}
	}
	_, err = io.WriteString(out, "]\n")
	return err
}
