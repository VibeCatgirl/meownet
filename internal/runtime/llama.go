// Package runtime manages local GGUF inference via llama-server (llama.cpp)
// or Ollama fallback, exposing an OpenAI-compatible HTTP endpoint.
package runtime

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"meownet/internal/hardware"
)

// Status describes the currently running local inference backend.
type Status struct {
	Engine      string          `json:"engine"` // llama-server, transformers, ollama, none
	GPUBackend  string          `json:"gpu_backend,omitempty"`
	ContextSize int             `json:"context_size,omitempty"`
	Running     bool            `json:"running"`
	ModelID     string          `json:"model_id,omitempty"`
	ModelPath   string          `json:"model_path,omitempty"`
	Port        int             `json:"port,omitempty"`
	BackendURL  string          `json:"backend_url,omitempty"`
	BinaryPath  string          `json:"binary_path,omitempty"`
	LastError   string          `json:"last_error,omitempty"`
	StartedUnix int64           `json:"started_unix,omitempty"`
	RPCServers  []string        `json:"rpc_servers,omitempty"`
	Install     InstallProgress `json:"install"`
}

// Manager starts, monitors, auto-installs, and stops the local inference engine process.
type Manager struct {
	mu        sync.Mutex
	cmd       *exec.Cmd
	status    Status
	rpcCmd    *exec.Cmd
	rpcStatus RPCStatus
	binPath   string
	engine    string
	cudaPath  string

	installMu   sync.Mutex
	installing  bool
	installDone chan struct{}
	installErr  error
}

// NewManager detects an installed inference engine (llama-server or ollama).
func NewManager() *Manager {
	engine, binPath := detectEngine()
	return &Manager{
		engine:  engine,
		binPath: binPath,
		status: Status{
			Engine:     engine,
			BinaryPath: binPath,
			Install: InstallProgress{
				Status:    "idle",
				TargetDir: AppDir(),
			},
		},
	}
}

// SetCUDAPath configures an optional local CUDA Toolkit directory
// whose bin/lib64 directories are injected into inference subprocesses.
func (m *Manager) SetCUDAPath(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cudaPath = path
}

// CUDAPath returns the configured local CUDA Toolkit path.
func (m *Manager) CUDAPath() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cudaPath
}

func (m *Manager) runtimeEnvLocked(binDir string) []string {
	env := os.Environ()
	if m.cudaPath != "" {
		env = append(env, "CUDA_PATH="+m.cudaPath)
		cudaBin := filepath.Join(m.cudaPath, "bin")
		sep := string(os.PathListSeparator)
		env = append(env, "PATH="+cudaBin+sep+os.Getenv("PATH"))
		if runtime.GOOS != "windows" {
			ld := filepath.Join(m.cudaPath, "lib64")
			if binDir != "" {
				ld = binDir + sep + ld
			}
			env = append(env, "LD_LIBRARY_PATH="+ld)
			return env
		}
	}
	if runtime.GOOS != "windows" && binDir != "" {
		env = append(env, "LD_LIBRARY_PATH="+binDir)
	}
	return env
}

// EngineName returns the detected inference engine name.
func (m *Manager) EngineName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.engine
}

// Status returns a snapshot of the runtime status.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status.GPUBackend == "" {
		dir := AppDir()
		if m.binPath != "" {
			dir = filepath.Dir(m.binPath)
		}
		m.status.GPUBackend = DetectGPUBackend(dir)
	}
	return m.status
}

// EnsureInstalled downloads llama-server into the application directory if missing.
func (m *Manager) EnsureInstalled(ctx context.Context) (string, error) {
	if engine, bin := detectEngine(); engine == "llama-server" && bin != "" {
		m.mu.Lock()
		m.engine = engine
		m.binPath = bin
		m.status.Engine = engine
		m.status.BinaryPath = bin
		m.status.Install = InstallProgress{
			Status:    "installed",
			TargetDir: filepath.Dir(bin),
			Percent:   100,
		}
		m.mu.Unlock()
		return bin, nil
	}

	m.installMu.Lock()
	if m.installing {
		done := m.installDone
		m.installMu.Unlock()
		select {
		case <-done:
			m.mu.Lock()
			bin := m.binPath
			m.mu.Unlock()
			return bin, m.installErr
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	m.installing = true
	done := make(chan struct{})
	m.installDone = done
	m.installErr = nil
	m.installMu.Unlock()

	defer func() {
		m.installMu.Lock()
		m.installing = false
		close(done)
		m.installMu.Unlock()
	}()

	targetDir := AppDir()
	m.setInstallProgress(InstallProgress{
		Active:    true,
		Status:    "checking",
		TargetDir: targetDir,
	})

	asset, tag, err := findReleaseAsset(ctx)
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
		Active:     true,
		Status:     "extracting",
		AssetName:  fmt.Sprintf("%s (%s)", asset.Name, tag),
		TargetDir:  targetDir,
		BytesDone:  asset.Size,
		BytesTotal: asset.Size,
		Percent:    100,
	})

	binPath, err := extractArchive(archivePath, targetDir)
	if err != nil {
		m.failInstall(targetDir, err)
		return "", err
	}

	m.mu.Lock()
	m.engine = "llama-server"
	m.binPath = binPath
	m.status.Engine = "llama-server"
	m.status.BinaryPath = binPath
	m.status.LastError = ""
	m.status.Install = InstallProgress{
		Active:    false,
		Status:    "installed",
		AssetName: asset.Name,
		TargetDir: targetDir,
		Percent:   100,
	}
	m.mu.Unlock()
	return binPath, nil
}

// Start launches a downloaded GGUF model on the specified local port.
// If llama-server is not yet installed, it is downloaded automatically into the app directory.
func (m *Manager) Start(modelID, modelPath string, port int) (Status, error) {
	return m.StartWithRPC(modelID, modelPath, port, nil)
}

// StartWithRPC launches a GGUF model using optional remote llama.cpp RPC worker endpoints
// to split model layers and compute across multiple nodes.
func (m *Manager) StartWithRPC(modelID, modelPath string, port int, rpcServers []string) (Status, error) {
	if port <= 0 {
		port = 8089
	}
	if _, err := os.Stat(modelPath); err != nil {
		m.mu.Lock()
		m.status.LastError = "model file not found: " + modelPath
		st := m.status
		m.mu.Unlock()
		return st, fmt.Errorf("model file not found: %w", err)
	}

	engine, binPath := detectEngine()
	if engine != "llama-server" && !(engine == "ollama" && isURLAlive("http://127.0.0.1:11434/api/tags")) {
		installedBin, err := m.EnsureInstalled(context.Background())
		if err != nil {
			m.mu.Lock()
			m.status.LastError = "Не удалось скачать llama-server: " + err.Error()
			st := m.status
			m.mu.Unlock()
			return st, err
		}
		engine = "llama-server"
		binPath = installedBin
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.stopLocked()
	m.engine = engine
	m.binPath = binPath
	m.status.Engine = engine
	m.status.BinaryPath = binPath

	if engine == "llama-server" && binPath != "" {
		threads := runtime.NumCPU()
		if threads > 2 {
			threads--
		}
		gpuBackend := DetectGPUBackend(filepath.Dir(binPath))
		ctxSize := pickAdaptiveContext(modelPath, gpuBackend, filepath.Dir(binPath))
		args := []string{
			"-m", modelPath,
			"--host", "127.0.0.1",
			"--port", strconv.Itoa(port),
			"-t", strconv.Itoa(threads),
			"-c", strconv.Itoa(ctxSize),
		}
		if gpuBackend != "cpu" {
			args = append(args, "-ngl", "99")
		}
		var cleanedRPC []string
		for _, srv := range rpcServers {
			if s := strings.TrimSpace(srv); s != "" {
				cleanedRPC = append(cleanedRPC, s)
			}
		}
		if len(cleanedRPC) > 0 {
			args = append(args, "--rpc", strings.Join(cleanedRPC, ","))
		}
		cmd := exec.Command(binPath, args...)
		cmd.Dir = filepath.Dir(binPath)
		cmd.Env = m.runtimeEnvLocked(filepath.Dir(binPath))
		var errBuf bytes.Buffer
		cmd.Stderr = &tailWriter{buf: &errBuf, limit: 1024}
		if err := cmd.Start(); err != nil {
			m.status.LastError = err.Error()
			return m.status, fmt.Errorf("start llama-server: %w", err)
		}
		m.cmd = cmd
		installState := m.status.Install
		m.status = Status{
			Engine:      "llama-server",
			GPUBackend:  gpuBackend,
			ContextSize: ctxSize,
			Running:     true,
			ModelID:     modelID,
			ModelPath:   modelPath,
			Port:        port,
			BackendURL:  fmt.Sprintf("http://127.0.0.1:%d", port),
			BinaryPath:  binPath,
			StartedUnix: time.Now().UTC().Unix(),
			RPCServers:  cleanedRPC,
			Install:     installState,
		}
		go func(c *exec.Cmd, id string, eb *bytes.Buffer) {
			err := c.Wait()
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.cmd == c {
				m.cmd = nil
				m.status.Running = false
				if err != nil {
					detail := strings.TrimSpace(eb.String())
					if detail != "" {
						m.status.LastError = fmt.Sprintf("model %s exited: %v (%s)", id, err, detail)
					} else {
						m.status.LastError = fmt.Sprintf("model %s exited: %v", id, err)
					}
				}
			}
		}(cmd, modelID, &errBuf)
		return m.status, nil
	}

	if engine == "ollama" && isURLAlive("http://127.0.0.1:11434/api/tags") {
		installState := m.status.Install
		m.status = Status{
			Engine:      "ollama",
			Running:     true,
			ModelID:     modelID,
			ModelPath:   modelPath,
			Port:        11434,
			BackendURL:  "http://127.0.0.1:11434",
			BinaryPath:  binPath,
			StartedUnix: time.Now().UTC().Unix(),
			Install:     installState,
		}
		return m.status, nil
	}

	return m.status, fmt.Errorf("no inference runtime available")
}

// Stop terminates the running inference subprocess if managed by MeowNet.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}

func pickAdaptiveContext(modelPath, gpuBackend, dataDir string) int {
	var modelMB int64
	if st, err := os.Stat(modelPath); err == nil {
		modelMB = st.Size() / (1024 * 1024)
	}
	hw := hardware.Collect(dataDir)
	var budgetMB int64
	if gpuBackend != "cpu" && hw.TotalVRAMMB > 0 {
		budgetMB = int64(hw.TotalVRAMMB) - modelMB - 512
	} else {
		budgetMB = int64(hw.RAMFreeMB) - modelMB - 1536
	}
	switch {
	case budgetMB >= 4096:
		return 32768
	case budgetMB >= 2048:
		return 16384
	case budgetMB >= 1024:
		return 8192
	default:
		return 4096
	}
}

func (m *Manager) stopLocked() {
	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
		m.cmd = nil
	}
	m.status.Running = false
	m.status.BackendURL = ""
	m.status.Port = 0
}

func (m *Manager) setInstallProgress(p InstallProgress) {
	m.mu.Lock()
	m.status.Install = p
	m.mu.Unlock()
}

func (m *Manager) failInstall(targetDir string, err error) {
	m.installMu.Lock()
	m.installErr = err
	m.installMu.Unlock()
	m.mu.Lock()
	m.status.LastError = "Ошибка авто-загрузки llama-server: " + err.Error()
	m.status.Install = InstallProgress{
		Active:    false,
		Status:    "failed",
		TargetDir: targetDir,
		Error:     err.Error(),
	}
	m.mu.Unlock()
}

func detectEngine() (string, string) {
	name := serverBinaryName()
	appDir := AppDir()
	localDirs := []string{appDir, filepath.Join(appDir, "bin"), "."}
	for _, dir := range localDirs {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			if abs, absErr := filepath.Abs(p); absErr == nil {
				return "llama-server", abs
			}
			return "llama-server", p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return "llama-server", p
	}
	if p, err := exec.LookPath("ollama"); err == nil {
		return "ollama", p
	}
	return "none", ""
}

func isURLAlive(rawURL string) bool {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(rawURL)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode < 500
}

type tailWriter struct {
	mu    sync.Mutex
	buf   *bytes.Buffer
	limit int
}

func (tw *tailWriter) Write(p []byte) (int, error) {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	if len(p) >= tw.limit {
		tw.buf.Reset()
		tw.buf.Write(p[len(p)-tw.limit:])
		return len(p), nil
	}
	if tw.buf.Len()+len(p) > tw.limit {
		overflow := tw.buf.Len() + len(p) - tw.limit
		tw.buf.Next(overflow)
	}
	return tw.buf.Write(p)
}
