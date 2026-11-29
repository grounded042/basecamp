// Package remotewire defines the fixed messages on the offline worker's
// host-initiated control channel and its read-only request disk.
package remotewire

import (
	"crypto/sha256"
	"errors"
	"io"

	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/job"
)

const (
	Workspace = "/var/lib/basecamp-job/workspace"
	Ready     = 'R'
	Stream    = 'W'
	Finish    = 'F'
	OK        = '1'
)

func WriteRequest(w io.Writer, req job.Request, verifier [sha256.Size]byte) error {
	var header [512]byte
	copy(header[:8], "BCREMOTE")
	copy(header[8:], verifier[:])
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	return diskio.WriteRequest(w, req)
}

func ReadRequest(r io.Reader) (job.Request, [sha256.Size]byte, error) {
	var header [512]byte
	var verifier [sha256.Size]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return job.Request{}, verifier, err
	}
	if string(header[:8]) != "BCREMOTE" {
		return job.Request{}, verifier, errors.New("missing remote worker request")
	}
	copy(verifier[:], header[8:])
	req, err := diskio.ReadRequest(r)
	return req, verifier, err
}
