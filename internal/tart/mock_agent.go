package tart

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/job"
)

type MockAgent struct{}

func (MockAgent) Run(ctx context.Context, instance job.Worker, req job.Request) ([]byte, error) {
	w, ok := instance.(*worker)
	if !ok {
		return nil, errors.New("offline disk agent requires a Tart worker")
	}

	input := filepath.Join(w.dir, "request.raw")
	result := filepath.Join(w.dir, "result.raw")
	if err := createDisk(input, func(f *os.File) error { return diskio.WriteSource(ctx, f, req, true) }); err != nil {
		return nil, fmt.Errorf("stage source disk: %w", err)
	}
	if err := createDisk(result, func(f *os.File) error { return f.Truncate(diskio.ResultSize) }); err != nil {
		return nil, fmt.Errorf("stage result disk: %w", err)
	}
	if err := w.bootOffline(ctx, input, result); err != nil {
		return nil, err
	}
	return readPatch(result)
}

func readPatch(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return diskio.ReadResult(f)
}

func createDisk(path string, write func(*os.File) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = write(f)
	return errors.Join(err, f.Close())
}
