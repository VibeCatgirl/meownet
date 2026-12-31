//go:build darwin

package hardware

import (
	"bytes"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"meownet/internal/protocol"
)

func collectCPULoadPct() float64 {
	return 0
}

func collectSystemSpecs() (cpuModel string, ramTotalMB, ramFreeMB uint64) {
	if out, err := exec.Command("sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil {
		cpuModel = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("sysctl", "-n", "hw.memsize").Output(); err == nil {
		if totalBytes, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64); err == nil {
			ramTotalMB = totalBytes / (1024 * 1024)
			ramFreeMB = ramTotalMB / 2 // conservative estimate without mach vm_stat CGO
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
	cmd := exec.Command("system_profiler", "SPDisplaysDataType")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil
	}
	var gpus []protocol.GPUInfo
	for _, line := range strings.Split(out.String(), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "Chipset Model:") {
			name := strings.TrimSpace(strings.TrimPrefix(trim, "Chipset Model:"))
			gpus = append(gpus, protocol.GPUInfo{
				Name:   name,
				Vendor: "Apple",
			})
		}
	}
	return gpus
}
