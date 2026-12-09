package codex

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

// Go's native JSON decoder holds the input and allocates interface values,
// slices and maps. Dense nested arrays take many times their wire size.
// Reserve memory for those objects and sample again for every request.
func requestDecodeWindow() (int64, error) {
	var available int64
	switch runtime.GOOS {
	case "darwin":
		data, err := exec.Command("/usr/bin/vm_stat").Output()
		if err != nil {
			return 0, err
		}
		lines := strings.Split(string(data), "\n")
		var pageSize int64
		if _, err := fmt.Sscanf(lines[0], "Mach Virtual Memory Statistics: (page size of %d bytes)", &pageSize); err != nil {
			return 0, fmt.Errorf("inspect available memory: %w", err)
		}
		for _, line := range lines[1:] {
			key, count, ok := strings.Cut(line, ":")
			if ok && (key == "Pages free" || key == "Pages speculative") {
				pages, _ := strconv.ParseInt(strings.Trim(strings.TrimSpace(count), "."), 10, 64)
				available += pages * pageSize
			}
		}
	case "linux":
		data, err := os.ReadFile("/proc/meminfo")
		if err != nil {
			return 0, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "MemAvailable:") {
				kib, _ := strconv.ParseInt(strings.Fields(line)[1], 10, 64)
				available = kib << 10
				break
			}
		}
		limit, limitErr := os.ReadFile("/sys/fs/cgroup/memory.max")
		current, currentErr := os.ReadFile("/sys/fs/cgroup/memory.current")
		if ceiling, err := strconv.ParseInt(strings.TrimSpace(string(limit)), 10, 64); err == nil && limitErr == nil && currentErr == nil {
			if used, err := strconv.ParseInt(strings.TrimSpace(string(current)), 10, 64); err == nil {
				available = min(available, ceiling-used)
			}
		}
	}
	const decoderAllocationRatio = 64
	if available < decoderAllocationRatio {
		return 0, errors.New("insufficient available memory for inference JSON decoding")
	}
	return available / decoderAllocationRatio, nil
}
