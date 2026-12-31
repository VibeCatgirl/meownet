//go:build windows

package hardware

import (
	"bytes"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"meownet/internal/protocol"
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

type fileTime struct {
	LowDateTime  uint32
	HighDateTime uint32
}

func (f fileTime) uint64() uint64 {
	return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime)
}

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procGlobalMemoryStatus = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetDiskFreeSpaceEx = kernel32.NewProc("GetDiskFreeSpaceExW")
	procGetSystemTimes     = kernel32.NewProc("GetSystemTimes")

	sysMu         sync.Mutex
	cachedCPUName string
	prevIdle      uint64
	prevKernel    uint64
	prevUser      uint64
	hasPrevCPU    bool
)

func collectCPULoadPct() float64 {
	var idle, kernel, user fileTime
	r, _, _ := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&idle)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)),
	)
	if r == 0 {
		return 0
	}
	curIdle := idle.uint64()
	curKernel := kernel.uint64()
	curUser := user.uint64()

	sysMu.Lock()
	defer sysMu.Unlock()
	if !hasPrevCPU {
		prevIdle, prevKernel, prevUser = curIdle, curKernel, curUser
		hasPrevCPU = true
		return 0
	}
	dIdle := curIdle - prevIdle
	dKernel := curKernel - prevKernel
	dUser := curUser - prevUser
	prevIdle, prevKernel, prevUser = curIdle, curKernel, curUser

	total := dKernel + dUser
	if total == 0 || dIdle > total {
		return 0
	}
	pct := float64(total-dIdle) / float64(total) * 100.0
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func collectSystemSpecs() (cpuModel string, ramTotalMB, ramFreeMB uint64) {
	var mem memoryStatusEx
	mem.Length = uint32(unsafe.Sizeof(mem))
	if r, _, _ := procGlobalMemoryStatus.Call(uintptr(unsafe.Pointer(&mem))); r != 0 {
		ramTotalMB = mem.TotalPhys / (1024 * 1024)
		ramFreeMB = mem.AvailPhys / (1024 * 1024)
	}

	sysMu.Lock()
	cpuModel = cachedCPUName
	sysMu.Unlock()
	if cpuModel == "" {
		cmd := exec.Command("powershell", "-NoProfile", "-Command",
			"(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)")
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Run(); err == nil {
			cpuModel = strings.TrimSpace(out.String())
			sysMu.Lock()
			cachedCPUName = cpuModel
			sysMu.Unlock()
		}
	}
	return cpuModel, ramTotalMB, ramFreeMB
}

func collectDiskFreeGB(dir string) uint64 {
	if dir == "" {
		dir = `C:\`
	}
	ptr, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return 0
	}
	var freeBytesAvailable, totalBytes, totalFreeBytes uint64
	if r, _, _ := procGetDiskFreeSpaceEx.Call(
		uintptr(unsafe.Pointer(ptr)),
		uintptr(unsafe.Pointer(&freeBytesAvailable)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFreeBytes)),
	); r != 0 {
		return freeBytesAvailable / (1024 * 1024 * 1024)
	}
	return 0
}

func collectFallbackGPUs() []protocol.GPUInfo {
	cmd := exec.Command("powershell", "-NoProfile", "-Command",
		"Get-CimInstance Win32_VideoController | ForEach-Object { \"$($_.Name)|$($_.AdapterRAM)\" }")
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
		parts := strings.Split(line, "|")
		name := strings.TrimSpace(parts[0])
		if name == "" {
			continue
		}
		var vramMB uint64
		if len(parts) > 1 {
			if raw, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64); err == nil {
				vramMB = raw / (1024 * 1024)
			}
		}
		vendor := "Unknown"
		upper := strings.ToUpper(name)
		switch {
		case strings.Contains(upper, "NVIDIA"):
			vendor = "NVIDIA"
		case strings.Contains(upper, "AMD") || strings.Contains(upper, "RADEON"):
			vendor = "AMD"
		case strings.Contains(upper, "INTEL"):
			vendor = "Intel"
		}
		gpus = append(gpus, protocol.GPUInfo{
			Name:   name,
			VRAMMB: vramMB,
			Vendor: vendor,
		})
	}
	return gpus
}
