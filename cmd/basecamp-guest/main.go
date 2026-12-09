// basecamp-guest runs once as an unprivileged user in the dedicated job image.
package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/mock"
)

func main() {
	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" || os.Geteuid() == 0 || len(os.Args) != 2 {
		os.Exit(1)
	}
	if err := run(os.Args[1]); err != nil {
		os.Exit(1)
	}
}

func run(git string) error {
	result, err := os.OpenFile("/dev/vdc", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer result.Close()
	patch, stage := job(git)
	if err := diskio.WriteResult(result, patch, stage); err != nil {
		return err
	}
	return result.Sync()
}

func job(git string) ([]byte, int) {
	ifaces, err := os.ReadDir("/sys/class/net")
	if err != nil || len(ifaces) != 1 || ifaces[0].Name() != "lo" {
		return nil, 1
	}
	in, err := os.Open("/dev/vdb")
	if err != nil {
		return nil, 2
	}
	req, err := diskio.ReadRequest(in)
	defer in.Close()
	if err != nil {
		return nil, 2
	}
	dir, err := os.MkdirTemp("/var/lib/basecamp-job", "run-")
	if err != nil {
		return nil, 3
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	patch, err := mock.Run(ctx, git, filepath.Join(dir, "workspace"), req)
	if err != nil || len(patch) == 0 || len(patch) > diskio.MaxPatch {
		return nil, 4
	}
	return patch, 0
}
