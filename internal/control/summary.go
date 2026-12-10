package control

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/secretstore"
)

// Leave half of the existing reply envelope for job metadata and events.
// This is a serialized record budget, not a truncation limit for agent text.
const maxSummaryRecord = maxState / 2

func agentSummaryFile(id string) string { return "job-" + id + ".summary" }

// Keep the result with the job's private state, outside the frequently
// rewritten snapshot and the diagnostic log rotation policy.
func (s *server) saveAgentSummary(id, text string) error {
	if !ValidID(id) || len(text) > maxSummaryRecord {
		return errors.New("invalid job summary record")
	}
	record, err := json.Marshal(text)
	if err != nil || len(record) > maxSummaryRecord {
		return errors.New("invalid job summary record")
	}
	return writeStateFile(s.dir, agentSummaryFile(id), func(f *os.File) error {
		if err := secretstore.CheckNoACLFD(f.Fd()); err != nil {
			return err
		}
		_, err := (execution.WorkFile{File: f}).Write(record)
		return err
	})
}

func (s *server) readAgentSummary(id string) string {
	if !ValidID(id) {
		return ""
	}
	f, err := openPrivate(filepath.Join(s.dir, agentSummaryFile(id)), os.O_RDONLY)
	if err != nil {
		return ""
	}
	defer f.Close()
	if secretstore.CheckNoACLFD(f.Fd()) != nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSummaryRecord+1))
	var text string
	if err != nil || len(data) > maxSummaryRecord || json.Unmarshal(data, &text) != nil {
		return ""
	}
	return text
}
