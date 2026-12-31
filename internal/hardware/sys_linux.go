//go:build linux

package hardware

import (
	"os"
	"strconv"
	"strings"
	"syscall"

	"meownet/internal/protocol"
)

func collectCPULoadPct() float64 {
	return 0
}

func collectSystemSpecs() (cpuModel string, ramTotalMB, ramFreeMB uint64) {
	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "model name") {
				if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
					cpuModel = strings.TrimSpace(parts[1])
					break
				}
			}
		}
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			valKB, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				ramTotalMB = valKB / 1024
			case "MemAvailable:":
				ramFreeMB = valKB / 1024
			}
		}
	}
	return cpuModel, ramTotalMB, ramFreeMB
}

func collectDiskFreeGB(dir string) uint64 {
	if dir == "" {
		dir = "/"
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs(dir, &stat); err != nil {
		return 0
	}
	return (stat.Bavail * uint64(stat.Bsize)) / (1024 * 1024 * 1024)
}

func collectFallbackGPUs() []protocol.GPUInfo {
	return nil
}
