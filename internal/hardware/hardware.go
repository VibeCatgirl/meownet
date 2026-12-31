// Package hardware collects cross-platform CPU, RAM, GPU, and fingerprint telemetry.
package hardware

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"meownet/internal/protocol"
)

// Collect gathers the current node's hardware specifications.
func Collect(dataDir string) protocol.HardwareInfo {
	hostname, _ := os.Hostname()
	cpuModel, ramTotalMB, ramFreeMB := collectSystemSpecs()
	if cpuModel == "" {
		cpuModel = runtime.GOARCH + " CPU"
	}
	diskFreeGB := collectDiskFreeGB(dataDir)
	gpus := collectGPUs()

	var totalVRAM, usedVRAM uint64
	var gpuUtilSum float64
	for _, g := range gpus {
		totalVRAM += g.VRAMMB
		usedVRAM += g.VRAMUsedMB
		gpuUtilSum += g.UtilPct
	}
	var gpuUtil float64
	if len(gpus) > 0 {
		gpuUtil = gpuUtilSum / float64(len(gpus))
	}

	fingerprint := buildFingerprint(hostname, cpuModel, runtime.NumCPU(), ramTotalMB, gpus)

	return protocol.HardwareInfo{
		Hostname:    hostname,
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		CPUModel:    strings.TrimSpace(cpuModel),
		CPUCores:    runtime.NumCPU(),
		CPULoadPct:  collectCPULoadPct(),
		RAMTotalMB:  ramTotalMB,
		RAMFreeMB:   ramFreeMB,
		DiskFreeGB:  diskFreeGB,
		GPUs:        gpus,
		Fingerprint: fingerprint,
		TotalVRAMMB: totalVRAM,
		VRAMUsedMB:  usedVRAM,
		GPUUtilPct:  gpuUtil,
	}
}

func collectGPUs() []protocol.GPUInfo {
	// NVIDIA GPUs via nvidia-smi work identically on Windows and Linux.
	if gpus := collectNvidiaGPUs(); len(gpus) > 0 {
		return gpus
	}
	return collectFallbackGPUs()
}

func collectNvidiaGPUs() []protocol.GPUInfo {
	path, err := exec.LookPath("nvidia-smi")
	if err != nil {
		return nil
	}
	cmd := exec.Command(path, "--query-gpu=name,memory.total,memory.used,utilization.gpu,uuid,driver_version", "--format=csv,noheader,nounits")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil
	}
	var gpus []protocol.GPUInfo
	for _, line := range strings.Split(out.String(), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		vram, _ := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
		var vramUsed uint64
		var utilPct float64
		var uuid, driver string
		if len(parts) > 2 {
			vramUsed, _ = strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
		}
		if len(parts) > 3 {
			utilPct, _ = strconv.ParseFloat(strings.TrimSpace(parts[3]), 64)
		}
		if len(parts) > 4 {
			uuid = strings.TrimSpace(parts[4])
		}
		if len(parts) > 5 {
			driver = strings.TrimSpace(parts[5])
		}
		gpus = append(gpus, protocol.GPUInfo{
			Name:       name,
			VRAMMB:     vram,
			VRAMUsedMB: vramUsed,
			UtilPct:    utilPct,
			UUID:       uuid,
			Driver:     driver,
			Vendor:     "NVIDIA",
		})
	}
	return gpus
}

func buildFingerprint(hostname, cpuModel string, cores int, ramTotalMB uint64, gpus []protocol.GPUInfo) string {
	var b strings.Builder
	b.WriteString(runtime.GOOS)
	b.WriteByte('|')
	b.WriteString(runtime.GOARCH)
	b.WriteByte('|')
	b.WriteString(hostname)
	b.WriteByte('|')
	b.WriteString(cpuModel)
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(cores))
	b.WriteByte('|')
	b.WriteString(strconv.FormatUint(ramTotalMB, 10))
	for _, g := range gpus {
		b.WriteByte('|')
		b.WriteString(g.Name)
		b.WriteByte(':')
		b.WriteString(g.UUID)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:16])
}
