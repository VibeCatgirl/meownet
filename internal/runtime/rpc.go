package runtime

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// RPCStatus describes the local ggml-rpc worker process used for distributed inference.
type RPCStatus struct {
	Available     bool   `json:"available"`
	Running       bool   `json:"running"`
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"`
	AdvertisedURL string `json:"advertised_addr,omitempty"`
	BinaryPath    string `json:"binary_path,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	StartedUnix   int64  `json:"started_unix,omitempty"`
}

// FindRPCBinary locates ggml-rpc-server (or legacy rpc-server) next to the app binary, in dist/, or in PATH.
func FindRPCBinary() string {
	names := []string{"ggml-rpc-server", "rpc-server"}
	if runtime.GOOS == "windows" {
		names = []string{"ggml-rpc-server.exe", "rpc-server.exe"}
	}
	for _, name := range names {
		candidates := []string{
			filepath.Join(AppDir(), name),
			filepath.Join(".", "dist", name),
			filepath.Join(".", name),
		}
		for _, c := range candidates {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				if abs, absErr := filepath.Abs(c); absErr == nil {
					return abs
				}
				return c
			}
		}
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

// RPCStatus returns the current status of the local rpc-server worker.
func (m *Manager) RPCStatus() RPCStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.rpcStatus
	bin := FindRPCBinary()
	st.Available = bin != ""
	if st.BinaryPath == "" {
		st.BinaryPath = bin
	}
	return st
}

// EnsureRPCInstalled downloads the llama.cpp release archive if rpc-server is missing.
func (m *Manager) EnsureRPCInstalled(ctx context.Context) (string, error) {
	if bin := FindRPCBinary(); bin != "" {
		return bin, nil
	}
	targetDir := AppDir()
	m.setInstallProgress(InstallProgress{
		Active:    true,
		Status:    "checking",
		TargetDir: targetDir,
	})
	asset, _, err := findReleaseAsset(ctx)
	if err != nil {
		m.failInstall(targetDir, err)
		return "", err
	}
	archivePath := filepath.Join(targetDir, asset.Name)
	defer func() { _ = os.Remove(archivePath) }()

	m.setInstallProgress(InstallProgress{
		Active:     true,
		Status:     "downloading",
		AssetName:  asset.Name,
		TargetDir:  targetDir,
		BytesTotal: asset.Size,
	})
	err = downloadToFile(ctx, asset.BrowserDownloadURL, archivePath, asset.Size, func(doneBytes, total int64, speed float64) {
		pct := 0.0
		if total > 0 {
			pct = float64(doneBytes) / float64(total) * 100
		}
		m.setInstallProgress(InstallProgress{
			Active:     true,
			Status:     "downloading",
			AssetName:  asset.Name,
			TargetDir:  targetDir,
			BytesDone:  doneBytes,
			BytesTotal: total,
			Percent:    pct,
			SpeedBps:   speed,
		})
	})
	if err != nil {
		m.failInstall(targetDir, err)
		return "", err
	}
	m.setInstallProgress(InstallProgress{
		Active:    true,
		Status:    "extracting",
		AssetName: asset.Name,
		TargetDir: targetDir,
		Percent:   100,
	})
	if _, err := extractArchive(archivePath, targetDir); err != nil {
		m.failInstall(targetDir, err)
		return "", err
	}
	bin := FindRPCBinary()
	if bin == "" {
		err := fmt.Errorf("архив %s не содержит rpc-server", asset.Name)
		m.failInstall(targetDir, err)
		return "", err
	}
	m.setInstallProgress(InstallProgress{
		Active:    false,
		Status:    "installed",
		AssetName: asset.Name,
		TargetDir: targetDir,
		Percent:   100,
	})
	return bin, nil
}

// StartRPC launches rpc-server so other nodes can offload layers via llama-server --rpc.
func (m *Manager) StartRPC(bindHost, advertisedHost string, port int) (RPCStatus, error) {
	if port <= 0 {
		port = 50052
	}
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	bin := FindRPCBinary()
	if bin == "" {
		installed, err := m.EnsureRPCInstalled(context.Background())
		if err != nil {
			msg := "Не удалось авто-установить rpc-server: " + err.Error()
			m.mu.Lock()
			m.rpcStatus = RPCStatus{Available: false, LastError: msg}
			st := m.rpcStatus
			m.mu.Unlock()
			return st, fmt.Errorf("%s", msg)
		}
		bin = installed
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.stopRPCLocked()

	args := []string{"-H", bindHost, "-p", strconv.Itoa(port)}
	cmd := exec.Command(bin, args...)
	cmd.Dir = filepath.Dir(bin)
	cmd.Env = m.runtimeEnvLocked(filepath.Dir(bin))
	if err := cmd.Start(); err != nil {
		m.rpcStatus = RPCStatus{
			Available:  true,
			BinaryPath: bin,
			LastError:  err.Error(),
		}
		return m.rpcStatus, fmt.Errorf("start rpc-server: %w", err)
	}

	advAddr := ""
	if h := strings.TrimSpace(advertisedHost); h != "" {
		advAddr = fmt.Sprintf("%s:%d", h, port)
	}

	m.rpcCmd = cmd
	m.rpcStatus = RPCStatus{
		Available:     true,
		Running:       true,
		Host:          bindHost,
		Port:          port,
		AdvertisedURL: advAddr,
		BinaryPath:    bin,
		StartedUnix:   time.Now().UTC().Unix(),
	}

	go func(c *exec.Cmd) {
		err := c.Wait()
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.rpcCmd == c {
			m.rpcCmd = nil
			m.rpcStatus.Running = false
			if err != nil {
				m.rpcStatus.LastError = fmt.Sprintf("rpc-server exited: %v", err)
			}
		}
	}(cmd)

	return m.rpcStatus, nil
}

// StopRPC terminates the running rpc-server worker subprocess.
func (m *Manager) StopRPC() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopRPCLocked()
}

func (m *Manager) stopRPCLocked() {
	if m.rpcCmd != nil && m.rpcCmd.Process != nil {
		_ = m.rpcCmd.Process.Kill()
		_, _ = m.rpcCmd.Process.Wait()
	}
	m.rpcCmd = nil
	m.rpcStatus.Running = false
}
