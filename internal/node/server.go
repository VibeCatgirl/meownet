// Package node implements the cross-platform MeowNet node desktop/web app.
package node

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"meownet/internal/antifraud"
	"meownet/internal/hardware"
	"meownet/internal/huggingface"
	"meownet/internal/lan"
	"meownet/internal/protocol"
	"meownet/internal/runtime"
)

//go:embed web/*
var webFS embed.FS

// Config configures the local node application.
type Config struct {
	ListenAddr     string
	DataDir        string
	DefaultSaveDir string
	CoordinatorURL string
	DisplayName    string
	OpenBrowser    bool
}

type nodeState struct {
	NodeID         string               `json:"node_id"`
	DisplayName    string               `json:"display_name"`
	CoordinatorURL string               `json:"coordinator_url"`
	Token          string               `json:"token,omitempty"`
	CertSerial     string               `json:"cert_serial,omitempty"`
	CertExpiresAt  time.Time            `json:"cert_expires_at,omitempty"`
	TrustScore     int                  `json:"trust_score"`
	TrustStatus    string               `json:"trust_status"`
	Connected      bool                 `json:"connected"`
	Models         []protocol.ModelInfo `json:"models"`
	DefaultSaveDir string               `json:"default_save_dir"`
	CUDAPath       string               `json:"cuda_path,omitempty"`
}

// App owns the node's identity, hardware telemetry, download queue, runtime, and coordinator link.
type App struct {
	cfg       Config
	startedAt time.Time
	privKey   *ecdsa.PrivateKey
	pubKeyPEM string
	hf        *huggingface.Client
	rt        *runtime.Manager
	lan       *lan.Service

	mu             sync.RWMutex
	state          nodeState
	hw             protocol.HardwareInfo
	hwUpdatedAt    time.Time
	downloads      map[string]*protocol.DownloadProgress
	cancels        map[string]context.CancelFunc
	hbCancel       context.CancelFunc
	relayListeners []net.Listener
	lastErr        string
}

// NewApp initializes or loads node identity and prepares the local dashboard server.
func NewApp(cfg Config) (*App, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8787"
	}
	if cfg.DataDir == "" {
		home, _ := os.UserHomeDir()
		cfg.DataDir = filepath.Join(home, ".meownet")
	}
	if cfg.DefaultSaveDir == "" {
		home, _ := os.UserHomeDir()
		cfg.DefaultSaveDir = filepath.Join(home, "MeowNetModels")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DefaultSaveDir, 0o755); err != nil {
		return nil, err
	}

	priv, pubPEM, err := loadOrCreateKeypair(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("node keypair: %w", err)
	}

	a := &App{
		cfg:       cfg,
		startedAt: time.Now(),
		privKey:   priv,
		pubKeyPEM: pubPEM,
		hf:        huggingface.NewClient(os.Getenv("HF_TOKEN")),
		rt:        runtime.NewManager(),
		downloads: make(map[string]*protocol.DownloadProgress),
		cancels:   make(map[string]context.CancelFunc),
	}

	a.loadState()
	if cfg.CoordinatorURL != "" {
		a.state.CoordinatorURL = strings.TrimRight(cfg.CoordinatorURL, "/")
	}
	if cfg.DisplayName != "" {
		a.state.DisplayName = cfg.DisplayName
	}
	if a.state.DisplayName == "" {
		host, _ := os.Hostname()
		a.state.DisplayName = host
	}
	if a.state.DefaultSaveDir == "" {
		a.state.DefaultSaveDir = cfg.DefaultSaveDir
	}
	if a.state.NodeID == "" {
		raw := make([]byte, 8)
		_, _ = rand.Read(raw)
		a.state.NodeID = "node-" + hex.EncodeToString(raw)
	}
	a.hw = hardware.Collect(a.state.DefaultSaveDir)
	a.hw.RuntimeEngine = a.rt.EngineName()
	if a.state.CUDAPath != "" {
		a.rt.SetCUDAPath(a.state.CUDAPath)
	}
	a.lan = lan.NewService(a.state.NodeID, lan.DefaultPort, a.localLANPeer)
	a.saveState()

	return a, nil
}

// Run starts the local node HTTP server and blocks until ctx is cancelled.
func (a *App) Run(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", a.handleStatus)
	mux.HandleFunc("GET /api/cluster", a.handleCluster)
	mux.HandleFunc("GET /api/lan/peers", a.handleLANPeers)
	mux.HandleFunc("GET /api/models/search", a.handleSearchModels)
	mux.HandleFunc("GET /api/models/files", a.handleModelFiles)
	mux.HandleFunc("GET /api/models/disk", a.handleListDiskModels)
	mux.HandleFunc("DELETE /api/models/disk", a.handleDeleteDiskModel)
	mux.HandleFunc("POST /api/dialog/folder", a.handlePickFolder)
	mux.HandleFunc("POST /api/downloads", a.handleStartDownload)
	mux.HandleFunc("GET /api/downloads", a.handleListDownloads)
	mux.HandleFunc("POST /api/downloads/{id}/cancel", a.handleCancelDownload)
	mux.HandleFunc("POST /api/runtime/start", a.handleRuntimeStart)
	mux.HandleFunc("POST /api/runtime/stop", a.handleRuntimeStop)
	mux.HandleFunc("POST /api/runtime/rpc/start", a.handleRPCStart)
	mux.HandleFunc("POST /api/runtime/rpc/stop", a.handleRPCStop)
	mux.HandleFunc("GET /api/rpc/workers", a.handleNodeRPCWorkers)
	mux.HandleFunc("GET /api/integrations/opencode", a.handleOpenCodeStatus)
	mux.HandleFunc("POST /api/integrations/opencode", a.handleOpenCodeIntegrate)
	mux.HandleFunc("POST /api/settings/cuda", a.handleSetCUDAPath)
	mux.HandleFunc("POST /api/network/test", a.handleNetworkTest)
	mux.HandleFunc("POST /api/coordinator/connect", a.handleCoordinatorConnect)
	mux.HandleFunc("POST /api/coordinator/disconnect", a.handleCoordinatorDisconnect)

	// Local OpenAI-compatible proxy so the coordinator can route inference to this node.
	mux.HandleFunc("POST /v1/chat/completions", a.handleProxyChatCompletions)
	mux.HandleFunc("GET /v1/models", a.handleProxyModels)

	sub, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServer(http.FS(sub)))

	srv := &http.Server{
		Addr:              a.cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	url := "http://" + a.cfg.ListenAddr
	if strings.HasPrefix(a.cfg.ListenAddr, ":") {
		url = "http://127.0.0.1" + a.cfg.ListenAddr
	}
	log.Printf("[node] MeowNet Node UI running at %s (engine=%s)", url, a.rt.EngineName())
	if a.rt.EngineName() == "none" {
		go func() {
			log.Printf("[node] auto-downloading llama-server into %s ...", runtime.AppDir())
			if bin, err := a.rt.EnsureInstalled(ctx); err != nil {
				log.Printf("[node] llama-server auto-download failed: %v", err)
				a.mu.Lock()
				a.lastErr = "Ошибка авто-загрузки llama-server: " + err.Error()
				a.mu.Unlock()
			} else {
				log.Printf("[node] llama-server ready at %s", bin)
				a.mu.Lock()
				a.hw.RuntimeEngine = "llama-server"
				a.lastErr = ""
				a.mu.Unlock()
			}
		}()
	}
	// Auto-start RPC worker if rpc-server binary is present (avoid re-downloading zip without it).
	if runtime.FindRPCBinary() != "" {
		go func() {
			if st, err := a.rt.StartRPC("0.0.0.0", "", 50052); err != nil {
				log.Printf("[node] rpc-server auto-start skipped: %v", err)
			} else {
				log.Printf("[node] rpc-server auto-started on port %d", st.Port)
				a.sendHeartbeatNow()
			}
		}()
	}
	a.lan.Start(ctx)
	// Auto-resume last running model on startup so restarting the app keeps serving.
	var resumeModel *protocol.ModelInfo
	a.mu.Lock()
	if a.state.CoordinatorURL != "" {
		// Require a fresh session from auto-connect before dialing RPC relay
		// so we never hit 401 with a stale persisted token on startup.
		a.state.Connected = false
	}
	for i := range a.state.Models {
		if a.state.Models[i].Status == "running" {
			cp := a.state.Models[i]
			if cp.LocalPath != "" {
				if _, err := os.Stat(cp.LocalPath); err == nil {
					resumeModel = &cp
				}
			}
			a.state.Models[i].Status = "ready"
			a.state.Models[i].Port = 0
			a.state.Models[i].BackendURL = ""
		}
	}
	a.saveState()
	a.mu.Unlock()
	a.startRPCRelayWorkerLoop(ctx)
	go a.syncOpenCodeIfConfigured()
	if a.cfg.OpenBrowser {
		go func() {
			time.Sleep(400 * time.Millisecond)
			OpenBrowser(url)
		}()
	}
	if resumeModel != nil {
		go func(m protocol.ModelInfo) {
			log.Printf("[node] auto-resuming model %s (%s)...", m.ID, m.LocalPath)
			var st runtime.Status
			var err error
			st, err = a.rt.StartWithRPC(m.ID, m.LocalPath, 8089, nil)
			a.mu.Lock()
			if err == nil && st.Running {
				a.setModelStatusLocked(m.ID, "running", st.Port, st.BackendURL)
				a.lastErr = ""
			} else if err != nil {
				a.lastErr = err.Error()
			}
			a.saveState()
			a.mu.Unlock()
			if st.Running {
				go a.sendHeartbeatNow()
			}
		}(*resumeModel)
	}

	// Auto-connect to coordinator on startup so the node works out of the box.
	go func() {
		a.mu.RLock()
		coordURL := a.state.CoordinatorURL
		displayName := a.state.DisplayName
		a.mu.RUnlock()
		if coordURL == "" {
			return
		}
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if err := a.connectToCoordinator(coordURL, displayName, ""); err == nil {
				log.Printf("[node] auto-connected to coordinator %s", coordURL)
				return
			} else {
				log.Printf("[node] auto-connect retry in 10s (%s): %v", coordURL, err)
				a.mu.Lock()
				a.lastErr = "Ожидание подключения к координатору: " + err.Error()
				a.mu.Unlock()
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
		}
	}()

	go func() {
		<-ctx.Done()
		a.stopRelayListeners()
		a.rt.Stop()
		a.rt.StopRPC()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (a *App) handleSetCUDAPath(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CUDAPath string `json:"cuda_path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	p := strings.TrimSpace(req.CUDAPath)
	if p != "" {
		st, err := os.Stat(p)
		if err != nil || !st.IsDir() {
			writeErr(w, http.StatusBadRequest, "Указанная папка CUDA не найдена: "+p)
			return
		}
	}
	a.mu.Lock()
	a.state.CUDAPath = p
	a.saveState()
	a.mu.Unlock()
	a.rt.SetCUDAPath(p)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cuda_path": p})
}

func (a *App) handleNetworkTest(w http.ResponseWriter, r *http.Request) {
	type checkItem struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Ms     int64  `json:"ms"`
		Detail string `json:"detail"`
	}
	checks := make([]checkItem, 0, 4)

	a.mu.RLock()
	coordURL := strings.TrimRight(a.state.CoordinatorURL, "/")
	a.mu.RUnlock()

	if coordURL != "" {
		t0 := time.Now()
		resp, err := a.coordClient().Get(coordURL + "/health")
		ms := time.Since(t0).Milliseconds()
		if err != nil {
			checks = append(checks, checkItem{Name: "Координатор (/health)", OK: false, Ms: ms, Detail: err.Error()})
		} else {
			_ = resp.Body.Close()
			checks = append(checks, checkItem{Name: "Координатор (/health)", OK: resp.StatusCode == 200, Ms: ms, Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)})
		}

		t1 := time.Now()
		resp2, err2 := a.coordClient().Get(coordURL + "/api/cluster")
		ms2 := time.Since(t1).Milliseconds()
		if err2 != nil {
			checks = append(checks, checkItem{Name: "Кластер (/api/cluster)", OK: false, Ms: ms2, Detail: err2.Error()})
		} else {
			var body struct {
				Clusters []struct {
					ModelID     string `json:"model_id"`
					NodesOnline int    `json:"nodes_online"`
				} `json:"clusters"`
			}
			_ = json.NewDecoder(resp2.Body).Decode(&body)
			_ = resp2.Body.Close()
			totalNodes := 0
			for _, c := range body.Clusters {
				totalNodes += c.NodesOnline
			}
			checks = append(checks, checkItem{
				Name:   "Кластер (/api/cluster)",
				OK:     resp2.StatusCode == 200,
				Ms:     ms2,
				Detail: fmt.Sprintf("Групп моделей: %d · нод в кластере: %d", len(body.Clusters), totalNodes),
			})
		}

		t2 := time.Now()
		resp3, err3 := a.coordClient().Get(coordURL + "/v1/models")
		ms3 := time.Since(t2).Milliseconds()
		if err3 != nil {
			checks = append(checks, checkItem{Name: "Шлюз API (/v1/models)", OK: false, Ms: ms3, Detail: err3.Error()})
		} else {
			_ = resp3.Body.Close()
			checks = append(checks, checkItem{Name: "Шлюз API (/v1/models)", OK: resp3.StatusCode == 200, Ms: ms3, Detail: fmt.Sprintf("HTTP %d", resp3.StatusCode)})
		}

		// Real RPC worker TCP reachability check.
		a.mu.RLock()
		selfID := a.state.NodeID
		a.mu.RUnlock()
		if rResp, rErr := a.coordClient().Get(coordURL + "/api/rpc/workers?exclude=" + url.QueryEscape(selfID)); rErr == nil {
			var wb struct {
				Workers []struct {
					DisplayName string `json:"display_name"`
					RPCAddr     string `json:"rpc_addr"`
				} `json:"workers"`
				RelayStandby int `json:"relay_standby_workers"`
			}
			_ = json.NewDecoder(rResp.Body).Decode(&wb)
			_ = rResp.Body.Close()
			if len(wb.Workers) == 0 {
				checks = append(checks, checkItem{Name: "RPC-воркеры (совместный инференс)", OK: true, Detail: "Удалённых RPC-воркеров пока нет (работает только этот ПК)"})
			} else {
				reachable := 0
				tRPC := time.Now()
				for _, wk := range wb.Workers {
					if conn, dErr := net.DialTimeout("tcp", wk.RPCAddr, 1500*time.Millisecond); dErr == nil {
						_ = conn.Close()
						reachable++
					}
				}
				ok := reachable > 0 || wb.RelayStandby > 0
				detail := fmt.Sprintf("Прямой TCP: %d из %d · Relay standby: %d", reachable, len(wb.Workers), wb.RelayStandby)
				checks = append(checks, checkItem{
					Name:   "RPC-воркеры (совместный инференс)",
					OK:     ok,
					Ms:     time.Since(tRPC).Milliseconds(),
					Detail: detail,
				})
			}
		}
	} else {
		checks = append(checks, checkItem{Name: "Координатор", OK: false, Detail: "Адрес не указан"})
	}

	// Check direct LAN peers (works even without a coordinator).
	if a.lan != nil {
		lanPeers := a.lan.ListPeers()
		tLAN := time.Now()
		lanReachable := 0
		for _, p := range lanPeers {
			if !p.RPCActive || p.IP == "" || p.RPCPort <= 0 {
				continue
			}
			addr := net.JoinHostPort(p.IP, strconv.Itoa(p.RPCPort))
			if conn, dErr := net.DialTimeout("tcp", addr, 500*time.Millisecond); dErr == nil {
				_ = conn.Close()
				lanReachable++
			}
		}
		lanDetail := "В локальной сети других нод пока не найдено"
		if len(lanPeers) > 0 {
			lanDetail = fmt.Sprintf("Найдено %d · прямой RPC TCP: %d", len(lanPeers), lanReachable)
		}
		checks = append(checks, checkItem{
			Name:   "LAN-пиры (прямой TCP)",
			OK:     len(lanPeers) == 0 || lanReachable > 0,
			Ms:     time.Since(tLAN).Milliseconds(),
			Detail: lanDetail,
		})
	}

	rt := a.rt.Status()
	if rt.Running && rt.BackendURL != "" {
		payload, _ := json.Marshal(map[string]any{
			"model":      rt.ModelID,
			"max_tokens": 8,
			"messages":   []map[string]string{{"role": "user", "content": "Hi"}},
		})
		hc := &http.Client{Timeout: 30 * time.Second}
		t3 := time.Now()
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, rt.BackendURL+"/v1/chat/completions", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		resp4, err4 := hc.Do(req)
		ms4 := time.Since(t3).Milliseconds()
		if err4 != nil {
			checks = append(checks, checkItem{Name: "Локальная модель", OK: false, Ms: ms4, Detail: err4.Error()})
		} else {
			_ = resp4.Body.Close()
			checks = append(checks, checkItem{
				Name:   "Локальная модель",
				OK:     resp4.StatusCode == 200,
				Ms:     ms4,
				Detail: fmt.Sprintf("%s · HTTP %d", rt.ModelID, resp4.StatusCode),
			})
		}

		// End-to-end routed inference through the coordinator cluster.
		if coordURL != "" {
			t4 := time.Now()
			cReq, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, coordURL+"/v1/chat/completions", bytes.NewReader(payload))
			cReq.Header.Set("Content-Type", "application/json")
			cResp, cErr := a.coordClient().Do(cReq)
			ms5 := time.Since(t4).Milliseconds()
			if cErr != nil {
				checks = append(checks, checkItem{Name: "Кластерный запрос через координатор", OK: false, Ms: ms5, Detail: cErr.Error()})
			} else {
				var out struct {
					Choices []struct {
						Message struct {
							Content string `json:"content"`
						} `json:"message"`
					} `json:"choices"`
				}
				_ = json.NewDecoder(cResp.Body).Decode(&out)
				_ = cResp.Body.Close()
				snippet := ""
				if len(out.Choices) > 0 {
					snippet = strings.TrimSpace(out.Choices[0].Message.Content)
					if len(snippet) > 48 {
						snippet = snippet[:48] + "…"
					}
				}
				detail := fmt.Sprintf("HTTP %d", cResp.StatusCode)
				if snippet != "" {
					detail += " · «" + snippet + "»"
				}
				checks = append(checks, checkItem{
					Name:   "Кластерный запрос через координатор",
					OK:     cResp.StatusCode == 200,
					Ms:     ms5,
					Detail: detail,
				})
			}
		}
	} else {
		checks = append(checks, checkItem{Name: "Локальная модель", OK: false, Detail: "Модель сейчас не запущена"})
	}

	allOK := len(checks) > 0
	for _, c := range checks {
		if !c.OK {
			allOK = false
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     allOK,
		"checks": checks,
	})
}

func (a *App) handleStatus(w http.ResponseWriter, _ *http.Request) {
	a.reconcileModelsWithDisk()

	a.mu.RLock()
	needRefresh := time.Since(a.hwUpdatedAt) >= 3*time.Second
	saveDir := a.state.DefaultSaveDir
	a.mu.RUnlock()

	if needRefresh {
		fresh := hardware.Collect(saveDir)
		fresh.RuntimeEngine = a.rt.EngineName()
		a.mu.Lock()
		a.hw = fresh
		a.hwUpdatedAt = time.Now()
		a.mu.Unlock()
	}

	a.mu.RLock()
	st := a.state
	hw := a.hw
	lastErr := a.lastErr
	a.mu.RUnlock()

	hw.RuntimeEngine = a.rt.EngineName()
	var lanInfo map[string]any
	if a.lan != nil {
		lanInfo = map[string]any{
			"listening": a.lan.Listening(),
			"self_ip":   a.lan.LocalIP(),
			"count":     len(a.lan.ListPeers()),
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":      st,
		"hardware":   hw,
		"runtime":    a.rt.Status(),
		"rpc":        a.rt.RPCStatus(),
		"lan":        lanInfo,
		"last_error": lastErr,
	})
}

func (a *App) localLANPeer() lan.Peer {
	a.mu.RLock()
	displayName := a.state.DisplayName
	hw := a.hw
	a.mu.RUnlock()
	rpcSt := a.rt.RPCStatus()
	rtSt := a.rt.Status()
	httpPort := 8787
	if _, portStr, err := net.SplitHostPort(a.cfg.ListenAddr); err == nil {
		if p, convErr := fmt.Sscanf(portStr, "%d", &httpPort); p != 1 || convErr != nil {
			httpPort = 8787
		}
	}
	activeModel := ""
	if rtSt.Running {
		activeModel = rtSt.ModelID
	}
	return lan.Peer{
		NodeID:      a.state.NodeID,
		DisplayName: displayName,
		HTTPPort:    httpPort,
		RPCPort:     rpcSt.Port,
		RPCActive:   rpcSt.Running,
		CPUCores:    hw.CPUCores,
		RAMTotalMB:  hw.RAMTotalMB,
		VRAMTotalMB: hw.TotalVRAMMB,
		ActiveModel: activeModel,
	}
}

func (a *App) handleLANPeers(w http.ResponseWriter, _ *http.Request) {
	if a.lan == nil {
		writeJSON(w, http.StatusOK, map[string]any{"listening": false, "self_ip": "", "peers": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"listening": a.lan.Listening(),
		"self_ip":   a.lan.LocalIP(),
		"peers":     a.lan.ListPeers(),
	})
}

func (a *App) handleCluster(w http.ResponseWriter, r *http.Request) {
	rt := a.rt.Status()
	a.mu.RLock()
	coordURL := a.state.CoordinatorURL
	connected := a.state.Connected
	nodeID := a.state.NodeID
	a.mu.RUnlock()

	model := strings.TrimSpace(r.URL.Query().Get("model"))
	if model == "" && rt.Running {
		model = rt.ModelID
	}
	if !connected || coordURL == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"connected":    false,
			"self_node_id": nodeID,
			"model":        model,
			"clusters":     []any{},
		})
		return
	}

	target := coordURL + "/api/cluster"
	if model != "" {
		target += "?model=" + url.QueryEscape(model)
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, err := a.coordClient().Do(req)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"connected":    true,
			"self_node_id": nodeID,
			"model":        model,
			"clusters":     []any{},
			"warning":      err.Error(),
		})
		return
	}
	defer resp.Body.Close()

	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		writeErr(w, http.StatusBadGateway, "invalid cluster response")
		return
	}
	payload["connected"] = true
	payload["self_node_id"] = nodeID
	if _, ok := payload["model"]; !ok {
		payload["model"] = model
	}
	writeJSON(w, http.StatusOK, payload)
}

func (a *App) handleSearchModels(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	format := strings.TrimSpace(r.URL.Query().Get("format"))
	preset := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("preset")))
	if format == "" {
		format = "all"
	}
	// Default curated starter view: tested chat & coding models that work out of the box.
	if q == "" && (preset == "" || preset == "recommended" || preset == "chat" || preset == "coding") {
		curated := huggingface.CuratedModels()
		filtered := make([]protocol.HFModel, 0, len(curated))
		for _, m := range curated {
			if format != "all" && m.Format != format {
				continue
			}
			if preset == "chat" || preset == "coding" {
				hasTag := false
				for _, t := range m.Tags {
					if strings.EqualFold(t, preset) {
						hasTag = true
						break
					}
				}
				if !hasTag {
					continue
				}
			}
			filtered = append(filtered, m)
		}
		writeJSON(w, http.StatusOK, map[string]any{"models": filtered, "source": "curated"})
		return
	}

	a.mu.RLock()
	coordURL := a.state.CoordinatorURL
	a.mu.RUnlock()

	// Prefer Hugging Face directly; fall back to coordinator catalog or curated list.
	models, err := a.hf.SearchModels(r.Context(), q, format, 24)
	if err != nil && coordURL != "" {
		target := coordURL + "/api/catalog?q=" + url.QueryEscape(q) + "&format=" + url.QueryEscape(format)
		if resp, err2 := a.coordClient().Get(target); err2 == nil {
			defer resp.Body.Close()
			var body struct {
				Models []protocol.HFModel `json:"models"`
			}
			if json.NewDecoder(resp.Body).Decode(&body) == nil && len(body.Models) > 0 {
				writeJSON(w, http.StatusOK, map[string]any{"models": body.Models, "source": "coordinator"})
				return
			}
		}
	}
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"models": huggingface.CuratedModels(), "source": "curated", "warning": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": models, "source": "huggingface"})
}

func (a *App) handleModelFiles(w http.ResponseWriter, r *http.Request) {
	repo := strings.TrimSpace(r.URL.Query().Get("repo"))
	if repo == "" {
		writeErr(w, http.StatusBadRequest, "repo is required")
		return
	}
	a.mu.RLock()
	coordURL := a.state.CoordinatorURL
	a.mu.RUnlock()

	files, err := a.hf.ListModelFiles(r.Context(), repo)
	if (err != nil || len(files) == 0) && coordURL != "" {
		target := coordURL + "/api/catalog/files?repo=" + url.QueryEscape(repo)
		if resp, err2 := a.coordClient().Get(target); err2 == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var body struct {
					Files []protocol.HFFile `json:"files"`
				}
				if json.NewDecoder(resp.Body).Decode(&body) == nil && len(body.Files) > 0 {
					writeJSON(w, http.StatusOK, map[string]any{"repo": repo, "files": body.Files, "source": "coordinator"})
					return
				}
			}
		}
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"repo": repo, "files": files, "source": "huggingface"})
}

func (a *App) handlePickFolder(w http.ResponseWriter, _ *http.Request) {
	a.mu.RLock()
	def := a.state.DefaultSaveDir
	a.mu.RUnlock()

	dir, err := pickDirectory(def)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "path": def, "error": err.Error()})
		return
	}
	a.mu.Lock()
	a.state.DefaultSaveDir = dir
	a.saveState()
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": dir})
}

func (a *App) handleStartDownload(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RepoID      string `json:"repo_id"`
		Filename    string `json:"filename"`
		Format      string `json:"format"`
		DownloadURL string `json:"download_url"`
		SizeBytes   int64  `json:"size_bytes"`
		Quant       string `json:"quant"`
		TargetDir   string `json:"target_dir"`
		AutoStart   bool   `json:"auto_start"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.DownloadURL == "" || req.Filename == "" {
		writeErr(w, http.StatusBadRequest, "download_url and filename are required")
		return
	}
	if req.TargetDir == "" {
		a.mu.RLock()
		req.TargetDir = a.state.DefaultSaveDir
		a.mu.RUnlock()
	}
	format := "gguf"
	destPath := filepath.Join(req.TargetDir, filepath.Base(req.Filename))
	idRaw := make([]byte, 6)
	_, _ = rand.Read(idRaw)
	dlID := hex.EncodeToString(idRaw)

	prog := &protocol.DownloadProgress{
		ID:         dlID,
		RepoID:     req.RepoID,
		Filename:   req.Filename,
		DestPath:   destPath,
		BytesTotal: req.SizeBytes,
		Status:     "downloading",
		AutoStart:  req.AutoStart,
		StartedAt:  time.Now().UTC().Unix(),
	}

	ctx, cancel := context.WithCancel(context.Background())
	a.mu.Lock()
	a.state.DefaultSaveDir = req.TargetDir
	a.downloads[dlID] = prog
	a.cancels[dlID] = cancel
	a.saveState()
	a.mu.Unlock()

	go func() {
		defer func() {
			a.mu.Lock()
			delete(a.cancels, dlID)
			a.mu.Unlock()
		}()
		err := a.hf.DownloadFile(ctx, req.DownloadURL, destPath, func(done, total int64, speed float64, eta int64) {
			a.mu.Lock()
			p := a.downloads[dlID]
			p.BytesDone = done
			if total > 0 {
				p.BytesTotal = total
				p.Percent = float64(done) / float64(total) * 100
			}
			p.SpeedBps = speed
			p.ETASeconds = eta
			a.mu.Unlock()
		})

		a.mu.Lock()
		p := a.downloads[dlID]
		if err != nil {
			if errors.Is(err, context.Canceled) {
				p.Status = "cancelled"
			} else {
				p.Status = "failed"
				p.Error = err.Error()
			}
			p.FinishedAt = time.Now().UTC().Unix()
			a.mu.Unlock()
			return
		}
		finalSize := req.SizeBytes
		if st, statErr := os.Stat(destPath); statErr == nil && st.Size() > 0 {
			finalSize = st.Size()
		}
		p.Status = "completed"
		p.Percent = 100
		if finalSize > 0 {
			p.BytesTotal = finalSize
			p.BytesDone = finalSize
		} else {
			p.BytesDone = p.BytesTotal
		}
		p.FinishedAt = time.Now().UTC().Unix()

		modelID := req.RepoID
		if modelID == "" {
			base := filepath.Base(req.Filename)
			base = strings.TrimSuffix(base, ".gguf")
			modelID = base
		}
		a.upsertModelLocked(protocol.ModelInfo{
			ID:        modelID,
			RepoID:    req.RepoID,
			Filename:  req.Filename,
			Format:    format,
			Quant:     req.Quant,
			SizeBytes: finalSize,
			LocalPath: destPath,
			Status:    "ready",
		})
		a.saveState()
		a.mu.Unlock()
		go a.syncOpenCodeIfConfigured()

		if req.AutoStart {
			peers := a.resolveRPCWorkersWithRelay(context.Background(), a.modelNeedsRelay(destPath))
			st, err := a.rt.StartWithRPC(modelID, destPath, 8089, peers)
			a.mu.Lock()
			if err == nil && st.Running {
				a.setModelStatusLocked(modelID, "running", st.Port, st.BackendURL)
				a.lastErr = ""
			} else if err != nil {
				a.lastErr = err.Error()
			} else if st.LastError != "" {
				a.lastErr = st.LastError
			}
			a.saveState()
			a.mu.Unlock()
			if st.Running {
				go a.syncOpenCodeIfConfigured()
				go a.sendHeartbeatNow()
			}
		}
	}()

	writeJSON(w, http.StatusAccepted, prog)
}

func (a *App) handleListDownloads(w http.ResponseWriter, _ *http.Request) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]*protocol.DownloadProgress, 0, len(a.downloads))
	for _, p := range a.downloads {
		cp := *p
		out = append(out, &cp)
	}
	writeJSON(w, http.StatusOK, map[string]any{"downloads": out})
}

func (a *App) handleCancelDownload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.mu.Lock()
	cancel, ok := a.cancels[id]
	a.mu.Unlock()
	if !ok {
		writeErr(w, http.StatusNotFound, "active download not found")
		return
	}
	cancel()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleRuntimeStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ModelID       string   `json:"model_id"`
		Path          string   `json:"path"`
		Port          int      `json:"port"`
		RPCServers    []string `json:"rpc_servers"`
		UseClusterRPC bool     `json:"use_cluster_rpc"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	a.mu.RLock()
	for _, m := range a.state.Models {
		if m.ID == req.ModelID {
			if req.Path == "" {
				req.Path = m.LocalPath
			}
			break
		}
	}
	a.mu.RUnlock()

	rpcList := append([]string{}, req.RPCServers...)
	if req.UseClusterRPC {
		allowRelay := a.modelNeedsRelay(req.Path)
		peers := a.resolveRPCWorkersWithRelay(r.Context(), allowRelay)
		rpcList = append(rpcList, peers...)
	}
	st, err := a.rt.StartWithRPC(req.ModelID, req.Path, req.Port, rpcList)
	a.mu.Lock()
	if st.Running {
		found := false
		for _, m := range a.state.Models {
			if m.ID == req.ModelID {
				found = true
				break
			}
		}
		if !found && req.ModelID != "" {
			var sizeBytes int64
			if fi, statErr := os.Stat(req.Path); statErr == nil {
				sizeBytes = fi.Size()
			}
			a.upsertModelLocked(protocol.ModelInfo{
				ID:        req.ModelID,
				Filename:  filepath.Base(req.Path),
				Format:    "gguf",
				SizeBytes: sizeBytes,
				LocalPath: req.Path,
				Status:    "ready",
			})
		}
		a.setModelStatusLocked(req.ModelID, "running", st.Port, st.BackendURL)
	}
	if err != nil {
		a.lastErr = err.Error()
	} else {
		a.lastErr = st.LastError
	}
	a.saveState()
	a.mu.Unlock()

	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	go a.syncOpenCodeIfConfigured()
	go a.sendHeartbeatNow()
	writeJSON(w, http.StatusOK, st)
}

func (a *App) handleRuntimeStop(w http.ResponseWriter, _ *http.Request) {
	a.stopRelayListeners()
	a.rt.Stop()
	a.mu.Lock()
	for i := range a.state.Models {
		if a.state.Models[i].Status == "running" {
			a.state.Models[i].Status = "ready"
			a.state.Models[i].Port = 0
			a.state.Models[i].BackendURL = ""
		}
	}
	a.saveState()
	a.mu.Unlock()
	go a.sendHeartbeatNow()
	writeJSON(w, http.StatusOK, a.rt.Status())
}

func (a *App) handleRPCStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host           string `json:"host"`
		AdvertisedHost string `json:"advertised_host"`
		Port           int    `json:"port"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	st, err := a.rt.StartRPC(req.Host, req.AdvertisedHost, req.Port)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	go a.sendHeartbeatNow()
	writeJSON(w, http.StatusOK, st)
}

func (a *App) handleRPCStop(w http.ResponseWriter, _ *http.Request) {
	a.rt.StopRPC()
	go a.sendHeartbeatNow()
	writeJSON(w, http.StatusOK, a.rt.RPCStatus())
}

func (a *App) handleNodeRPCWorkers(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	coordURL := a.state.CoordinatorURL
	connected := a.state.Connected
	nodeID := a.state.NodeID
	a.mu.RUnlock()
	if !connected || coordURL == "" {
		writeJSON(w, http.StatusOK, map[string]any{"workers": []any{}, "count": 0, "rpc_list": ""})
		return
	}
	target := coordURL + "/api/rpc/workers?exclude=" + url.QueryEscape(nodeID)
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, err := a.coordClient().Do(req)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"workers": []any{}, "count": 0, "rpc_list": "", "warning": err.Error()})
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (a *App) modelNeedsRelay(modelPath string) bool {
	if modelPath == "" {
		return false
	}
	st, err := os.Stat(modelPath)
	if err != nil {
		return false
	}
	a.mu.RLock()
	vramMB := a.hw.TotalVRAMMB
	a.mu.RUnlock()
	if vramMB == 0 {
		return true
	}
	// Only pull weights across a slow internet NAT relay if the model exceeds 80% of local VRAM.
	modelMB := uint64(st.Size() / (1024 * 1024))
	return modelMB > (vramMB*8)/10
}

func (a *App) fetchClusterRPCWorkers(ctx context.Context) ([]string, error) {
	return a.resolveRPCWorkersWithRelay(ctx, true), nil
}

func readJSONBody(resp *http.Response, dst any) error {
	return json.NewDecoder(resp.Body).Decode(dst)
}

func (a *App) handleCoordinatorConnect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CoordinatorURL string `json:"coordinator_url"`
		DisplayName    string `json:"display_name"`
		EndpointURL    string `json:"endpoint_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	coordURL := strings.TrimRight(strings.TrimSpace(req.CoordinatorURL), "/")
	if coordURL == "" {
		a.mu.RLock()
		coordURL = a.state.CoordinatorURL
		a.mu.RUnlock()
	}
	if coordURL == "" {
		writeErr(w, http.StatusBadRequest, "coordinator_url is required")
		return
	}

	if err := a.connectToCoordinator(coordURL, req.DisplayName, req.EndpointURL); err != nil {
		a.mu.Lock()
		a.lastErr = err.Error()
		a.mu.Unlock()
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}

	a.mu.RLock()
	st := a.state
	a.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": st})
}

func (a *App) handleCoordinatorDisconnect(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	if a.hbCancel != nil {
		a.hbCancel()
		a.hbCancel = nil
	}
	a.state.Connected = false
	a.saveState()
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleProxyModels(w http.ResponseWriter, _ *http.Request) {
	a.mu.RLock()
	models := a.state.Models
	a.mu.RUnlock()
	data := make([]map[string]any, 0)
	for _, m := range models {
		if m.Status == "running" {
			data = append(data, map[string]any{"id": m.ID, "object": "model", "owned_by": "meownet-node"})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data})
}

func (a *App) handleProxyChatCompletions(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read error")
		return
	}
	var payload struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &payload)

	rt := a.rt.Status()
	if !rt.Running || rt.BackendURL == "" {
		// Auto-start the requested local model (or first ready model) if none is running.
		var target *protocol.ModelInfo
		a.mu.RLock()
		for i := range a.state.Models {
			m := a.state.Models[i]
			if m.LocalPath == "" {
				continue
			}
			if _, statErr := os.Stat(m.LocalPath); statErr != nil {
				continue
			}
			if payload.Model != "" && (m.ID == payload.Model || m.RepoID == payload.Model) {
				cp := m
				target = &cp
				break
			}
			if target == nil {
				cp := m
				target = &cp
			}
		}
		a.mu.RUnlock()
		if target == nil {
			writeErr(w, http.StatusServiceUnavailable, "no model is currently running on this node")
			return
		}
		log.Printf("[node] auto-starting model %s for incoming /v1/chat/completions...", target.ID)
		var startErr error
		peers := a.resolveRPCWorkersWithRelay(r.Context(), a.modelNeedsRelay(target.LocalPath))
		rt, startErr = a.rt.StartWithRPC(target.ID, target.LocalPath, 8089, peers)
		if startErr != nil || !rt.Running || rt.BackendURL == "" {
			msg := "failed to start model"
			if startErr != nil {
				msg = startErr.Error()
			}
			writeErr(w, http.StatusServiceUnavailable, msg)
			return
		}
		a.mu.Lock()
		a.setModelStatusLocked(target.ID, "running", rt.Port, rt.BackendURL)
		a.saveState()
		a.mu.Unlock()
		go a.syncOpenCodeIfConfigured()
		go a.sendHeartbeatNow()
	}

	// Wait briefly if backend is still loading weights (HTTP 503 "Loading model"),
	// and fail immediately if the runtime process crashed.
	hc := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(90 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if r.Context().Err() != nil {
			return
		}
		live := a.rt.Status()
		if !live.Running {
			msg := live.LastError
			if msg == "" {
				msg = "backend process exited before becoming ready"
			}
			writeErr(w, http.StatusBadGateway, msg)
			return
		}
		resp, hErr := hc.Get(rt.BackendURL + "/health")
		if hErr == nil {
			code := resp.StatusCode
			_ = resp.Body.Close()
			if code == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !ready {
		writeErr(w, http.StatusGatewayTimeout, "model backend failed to become ready in time")
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, rt.BackendURL+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	transport := &http.Transport{
		ResponseHeaderTimeout: 5 * time.Minute,
	}
	client := &http.Client{Transport: transport}
	resp, err := client.Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()
	ct := resp.Header.Get("Content-Type")
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	isSSE := strings.Contains(strings.ToLower(ct), "text/event-stream")
	if isSSE {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
	}
	w.WriteHeader(resp.StatusCode)
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
		buf := make([]byte, 4096)
		sawFinish := false
		sawDone := false
		var tail string
		for {
			n, rErr := resp.Body.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if isSSE {
					combined := tail + string(chunk)
					if strings.Contains(combined, `"finish_reason":"`) || strings.Contains(combined, `"finish_reason": "`) {
						sawFinish = true
					}
					if strings.Contains(combined, "data: [DONE]") {
						sawDone = true
					}
					if len(combined) > 256 {
						tail = combined[len(combined)-256:]
					} else {
						tail = combined
					}
				}
				_, wErr := w.Write(chunk)
				fl.Flush()
				if wErr != nil {
					return
				}
			}
			if rErr != nil {
				if isSSE && r.Context().Err() == nil && (!sawFinish || !sawDone) {
					modelName := payload.Model
					if modelName == "" {
						modelName = rt.ModelID
					}
					if !sawFinish {
						term, _ := json.Marshal(map[string]any{
							"id":      fmt.Sprintf("chatcmpl-proxy-%d", time.Now().UnixNano()),
							"object":  "chat.completion.chunk",
							"created": time.Now().Unix(),
							"model":   modelName,
							"choices": []map[string]any{
								{
									"index":         0,
									"delta":         map[string]any{},
									"finish_reason": "stop",
								},
							},
						})
						_, _ = fmt.Fprintf(w, "\ndata: %s\n\n", term)
					}
					if !sawDone {
						_, _ = io.WriteString(w, "data: [DONE]\n\n")
					}
					fl.Flush()
				}
				break
			}
		}
		return
	}
	_, _ = io.Copy(w, resp.Body)
}

func (a *App) connectToCoordinator(coordURL, displayName, endpointURL string) error {
	a.mu.Lock()
	if displayName != "" {
		a.state.DisplayName = displayName
	}
	a.state.CoordinatorURL = coordURL
	a.hw = hardware.Collect(a.state.DefaultSaveDir)
	a.hw.RuntimeEngine = a.rt.EngineName()
	rpcSt := a.rt.RPCStatus()
	rpcAddr := rpcSt.AdvertisedURL
	if rpcSt.Running && rpcAddr == "" && rpcSt.Port > 0 {
		rpcAddr = fmt.Sprintf(":%d", rpcSt.Port)
	}
	regReq := protocol.RegisterRequest{
		NodeID:       a.state.NodeID,
		DisplayName:  a.state.DisplayName,
		EndpointURL:  endpointURL,
		RPCAddr:      rpcAddr,
		RPCActive:    rpcSt.Running,
		PublicKeyPEM: a.pubKeyPEM,
		Hardware:     a.hw,
		Models:       a.state.Models,
		Version:      "1.0.0",
	}
	a.mu.Unlock()

	raw, _ := json.Marshal(regReq)
	client := a.coordClient()
	resp, err := client.Post(coordURL+"/api/nodes/register", "application/json", bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("connect to coordinator: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("coordinator rejected registration (%d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}

	var regResp protocol.RegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&regResp); err != nil {
		return fmt.Errorf("decode register response: %w", err)
	}

	// Save trust cert and CA cert locally.
	_ = os.WriteFile(filepath.Join(a.cfg.DataDir, "node.crt"), []byte(regResp.TrustCertPEM), 0o644)
	_ = os.WriteFile(filepath.Join(a.cfg.DataDir, "ca.crt"), []byte(regResp.CACertPEM), 0o644)

	a.mu.Lock()
	a.state.Token = regResp.Token
	a.state.CertSerial = regResp.CertSerial
	a.state.CertExpiresAt = regResp.CertExpiresAt
	a.state.TrustScore = regResp.TrustScore
	a.state.TrustStatus = regResp.Status
	a.state.Connected = true
	a.lastErr = ""
	a.saveState()
	a.mu.Unlock()

	if regResp.Challenge != nil {
		_ = a.solveAndSubmitChallenge(coordURL, *regResp.Challenge)
	}

	a.startHeartbeatLoop(coordURL, endpointURL)
	return nil
}

func (a *App) sendHeartbeatNow() {
	a.mu.RLock()
	coordURL := a.state.CoordinatorURL
	connected := a.state.Connected
	a.mu.RUnlock()
	if connected && coordURL != "" {
		a.sendHeartbeat(coordURL, "")
	}
}

func (a *App) solveAndSubmitChallenge(coordURL string, ch protocol.Challenge) error {
	a.mu.RLock()
	hw := a.hw
	nodeID := a.state.NodeID
	a.mu.RUnlock()

	proof := antifraud.ComputeProof(ch, hw)
	sig, err := antifraud.SignProof(a.privKey, proof)
	if err != nil {
		return err
	}
	sub := protocol.ChallengeSubmission{
		NodeID:      nodeID,
		ChallengeID: ch.ID,
		Proof:       proof,
		Signature:   sig,
	}
	raw, _ := json.Marshal(sub)
	resp, err := a.coordClient().Post(coordURL+"/api/nodes/verify", "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var verdict protocol.ChallengeVerdict
	if err := json.NewDecoder(resp.Body).Decode(&verdict); err != nil {
		return err
	}
	a.mu.Lock()
	a.state.TrustScore = verdict.TrustScore
	a.state.TrustStatus = verdict.Status
	a.saveState()
	a.mu.Unlock()
	return nil
}

func (a *App) startHeartbeatLoop(coordURL, endpointURL string) {
	a.mu.Lock()
	if a.hbCancel != nil {
		a.hbCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.hbCancel = cancel
	a.mu.Unlock()

	go func() {
		// Immediate heartbeat to sync running models right after verification.
		a.sendHeartbeat(coordURL, endpointURL)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				a.sendHeartbeat(coordURL, endpointURL)
			}
		}
	}()

	// Outbound reverse-tunnel loop: pulls inference jobs from coordinator (works behind NAT).
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			a.pollAndExecuteJob(ctx, coordURL)
		}
	}()
}

func (a *App) pollAndExecuteJob(ctx context.Context, coordURL string) {
	a.mu.RLock()
	nodeID := a.state.NodeID
	token := a.state.Token
	a.mu.RUnlock()
	if nodeID == "" || token == "" {
		time.Sleep(2 * time.Second)
		return
	}

	raw, _ := json.Marshal(map[string]string{"node_id": nodeID})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, coordURL+"/api/nodes/jobs/poll", bytes.NewReader(raw))
	if err != nil {
		time.Sleep(2 * time.Second)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	client := a.coordClientWithTimeout(35 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		time.Sleep(2 * time.Second)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return
	}
	if resp.StatusCode != http.StatusOK {
		time.Sleep(2 * time.Second)
		return
	}

	var job protocol.InferenceJob
	if err := json.NewDecoder(resp.Body).Decode(&job); err != nil {
		return
	}
	a.executeJobAndReport(coordURL, job)
}

func (a *App) executeJobAndReport(coordURL string, job protocol.InferenceJob) {
	rt := a.rt.Status()
	result := protocol.InferenceJobResult{JobID: job.ID}

	if !rt.Running || rt.BackendURL == "" {
		// On-demand auto-start if we have the requested model downloaded locally.
		var candidate *protocol.ModelInfo
		a.mu.RLock()
		for i := range a.state.Models {
			m := a.state.Models[i]
			if m.LocalPath == "" {
				continue
			}
			if _, err := os.Stat(m.LocalPath); err != nil {
				continue
			}
			if job.Model == "" || m.ID == job.Model {
				cp := m
				candidate = &cp
				break
			}
		}
		a.mu.RUnlock()

		if candidate != nil {
			started, err := a.rt.Start(candidate.ID, candidate.LocalPath, 8089)
			if err == nil && started.Running {
				a.mu.Lock()
				a.setModelStatusLocked(candidate.ID, "running", started.Port, started.BackendURL)
				a.saveState()
				a.mu.Unlock()
				waitForLocalReady(started.BackendURL, 45*time.Second)
				rt = a.rt.Status()
			}
		}
	}

	if !rt.Running || rt.BackendURL == "" {
		result.StatusCode = http.StatusServiceUnavailable
		result.Error = "no model is currently running on this node"
	} else {
		path := job.Path
		if path == "" {
			path = "/v1/chat/completions"
		}
		req, err := http.NewRequest(http.MethodPost, rt.BackendURL+path, strings.NewReader(job.Body))
		if err != nil {
			result.StatusCode = http.StatusInternalServerError
			result.Error = err.Error()
		} else {
			req.Header.Set("Content-Type", "application/json")
			localClient := &http.Client{Timeout: 120 * time.Second}
			resp, err := localClient.Do(req)
			if err != nil {
				result.StatusCode = http.StatusBadGateway
				result.Error = err.Error()
			} else {
				defer resp.Body.Close()
				bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
				result.StatusCode = resp.StatusCode
				result.ContentType = resp.Header.Get("Content-Type")
				result.Body = string(bodyBytes)
			}
		}
	}

	payload, _ := json.Marshal(result)
	req, err := http.NewRequest(http.MethodPost, coordURL+"/api/nodes/jobs/"+job.ID+"/result", bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.coordClient().Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

func (a *App) sendHeartbeat(coordURL, endpointURL string) {
	rt := a.rt.Status()
	a.mu.RLock()
	token := a.state.Token
	nodeID := a.state.NodeID
	models := make([]protocol.ModelInfo, len(a.state.Models))
	copy(models, a.state.Models)
	saveDir := a.state.DefaultSaveDir
	a.mu.RUnlock()

	// Always reconcile reported model status with the live inference process.
	for i := range models {
		if rt.Running && models[i].ID == rt.ModelID {
			models[i].Status = "running"
			models[i].Port = rt.Port
			models[i].BackendURL = rt.BackendURL
		} else if models[i].Status == "running" {
			models[i].Status = "ready"
			models[i].Port = 0
			models[i].BackendURL = ""
		}
	}

	hw := hardware.Collect(saveDir)
	hw.RuntimeEngine = a.rt.EngineName()
	activeModel := ""
	if rt.Running {
		activeModel = rt.ModelID
	}

	rpcSt := a.rt.RPCStatus()
	rpcAddr := rpcSt.AdvertisedURL
	if rpcSt.Running && rpcAddr == "" && rpcSt.Port > 0 {
		rpcAddr = fmt.Sprintf(":%d", rpcSt.Port)
	}
	raw, _ := json.Marshal(protocol.HeartbeatRequest{
		NodeID:      nodeID,
		EndpointURL: endpointURL,
		RPCAddr:     rpcAddr,
		RPCActive:   rpcSt.Running,
		Hardware:    hw,
		Models:      models,
		ActiveModel: activeModel,
		UptimeSec:   int64(time.Since(a.startedAt).Seconds()),
	})
	req, err := http.NewRequest(http.MethodPost, coordURL+"/api/nodes/heartbeat", bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := a.coordClient().Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var hb protocol.HeartbeatResponse
	if json.NewDecoder(resp.Body).Decode(&hb) != nil {
		return
	}
	a.mu.Lock()
	a.hw = hw
	a.state.TrustScore = hb.TrustScore
	a.state.TrustStatus = hb.Status
	a.saveState()
	a.mu.Unlock()

	if hb.Challenge != nil {
		_ = a.solveAndSubmitChallenge(coordURL, *hb.Challenge)
	}
}

func (a *App) coordClient() *http.Client {
	return a.coordClientWithTimeout(20 * time.Second)
}

func (a *App) coordClientWithTimeout(timeout time.Duration) *http.Client {
	// Pin coordinator Root CA if downloaded; otherwise allow initial bootstrap handshake.
	pool, _ := x509.SystemCertPool()
	if pool == nil {
		pool = x509.NewCertPool()
	}
	caPath := filepath.Join(a.cfg.DataDir, "ca.crt")
	insecure := true
	if pemData, err := os.ReadFile(caPath); err == nil && pool.AppendCertsFromPEM(pemData) {
		insecure = false
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:            pool,
				InsecureSkipVerify: insecure, // used only before CA cert is fetched from coordinator
			},
		},
	}
}

func (a *App) upsertModelLocked(m protocol.ModelInfo) {
	for i := range a.state.Models {
		if a.state.Models[i].ID == m.ID {
			a.state.Models[i] = m
			return
		}
	}
	a.state.Models = append(a.state.Models, m)
}

func (a *App) setModelStatusLocked(modelID, status string, port int, backendURL string) {
	for i := range a.state.Models {
		if a.state.Models[i].ID == modelID {
			a.state.Models[i].Status = status
			a.state.Models[i].Port = port
			a.state.Models[i].BackendURL = backendURL
		} else if status == "running" && a.state.Models[i].Status == "running" {
			a.state.Models[i].Status = "ready"
			a.state.Models[i].Port = 0
			a.state.Models[i].BackendURL = ""
		}
	}
}

func (a *App) statePath() string {
	return filepath.Join(a.cfg.DataDir, "node-state.json")
}

func (a *App) loadState() {
	data, err := os.ReadFile(a.statePath())
	if err == nil {
		_ = json.Unmarshal(data, &a.state)
	}
}

func (a *App) saveState() {
	data, err := json.MarshalIndent(a.state, "", "  ")
	if err == nil {
		_ = os.WriteFile(a.statePath(), data, 0o600)
	}
}

func loadOrCreateKeypair(dataDir string) (*ecdsa.PrivateKey, string, error) {
	keyPath := filepath.Join(dataDir, "node.key")
	if data, err := os.ReadFile(keyPath); err == nil {
		if block, _ := pem.Decode(data); block != nil {
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
				if err == nil {
					pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
					return key, string(pubPEM), nil
				}
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, "", err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return key, string(pubPEM), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func waitForLocalReady(baseURL string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 2 * time.Second}
	for time.Now().Before(deadline) {
		resp, err := client.Get(baseURL + "/health")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
}
