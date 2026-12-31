// Package coordinator implements the MeowNet coordinator HTTP/TLS server.
package coordinator

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"meownet/internal/antifraud"
	"meownet/internal/certmgr"
	"meownet/internal/huggingface"
	"meownet/internal/protocol"
)

//go:embed web/*
var webFS embed.FS

const (
	onlineThreshold = 2 * time.Minute
	reverifyAfter   = 12 * time.Hour
	certRenewBefore = 5 * 24 * time.Hour
)

// Config configures the coordinator server.
type Config struct {
	ListenAddr string
	HTTPAddr   string // optional plain HTTP listener (redirect/health)
	DataDir    string
	Name       string
	PublicSANs []string
	AdminToken string
	APIKey     string // optional bearer key for /v1/* gateway; empty leaves /v1/* open
	UseTLS     bool
	HFToken    string
}

// Server serves node registration, anti-fraud challenges, OpenAI routing, and admin management.
type Server struct {
	cfg        Config
	store      *Store
	certs      *certmgr.Manager
	hf         *huggingface.Client
	adminToken string

	mu           sync.Mutex
	challenges   map[string]protocol.Challenge
	catalogAt    time.Time
	catalog      []protocol.HFModel
	jobQueues    map[string]chan protocol.InferenceJob
	jobResults   map[string]chan protocol.InferenceJobResult
	sessions     map[string]time.Time
	relayWaiters map[string][]*relayWaiter
}

// NewServer initializes the coordinator state, Root CA, and routes.
func NewServer(cfg Config) (*Server, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "./data/coordinator"
	}
	if cfg.Name == "" {
		cfg.Name = "MeowNet Coordinator"
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8443"
	}

	store, err := NewStore(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("init store: %w", err)
	}

	token := strings.TrimSpace(cfg.AdminToken)
	tokenFile := filepath.Join(cfg.DataDir, "admin.token")
	if token == "" {
		if b, err := os.ReadFile(tokenFile); err == nil {
			token = strings.TrimSpace(string(b))
		}
	}
	if token == "" {
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		token = hex.EncodeToString(raw)
		if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("write admin token: %w", err)
		}
	}

	cm, err := certmgr.New(certmgr.Config{
		Dir:          filepath.Join(cfg.DataDir, "certs"),
		CommonName:   cfg.Name,
		SANs:         cfg.PublicSANs,
		OnAuditEvent: store.AppendAudit,
	})
	if err != nil {
		return nil, fmt.Errorf("init cert manager: %w", err)
	}

	return &Server{
		cfg:        cfg,
		store:      store,
		certs:      cm,
		hf:         huggingface.NewClient(cfg.HFToken),
		adminToken: token,
		challenges: make(map[string]protocol.Challenge),
		jobQueues:  make(map[string]chan protocol.InferenceJob),
		jobResults: make(map[string]chan protocol.InferenceJobResult),
		sessions:   make(map[string]time.Time),
	}, nil
}

// AdminToken returns the active admin bearer token.
func (s *Server) AdminToken() string {
	return s.adminToken
}

// Run starts the coordinator server and blocks until context cancellation.
func (s *Server) Run(ctx context.Context) error {
	stopRenew := make(chan struct{})
	defer close(stopRenew)
	s.certs.StartAutoRenew(stopRenew, 6*time.Hour)

	handler := s.Handler()
	srv := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         s.certs.GetTLSConfig(),
	}

	var httpSrv *http.Server
	if s.cfg.HTTPAddr != "" {
		httpSrv = &http.Server{
			Addr:              s.cfg.HTTPAddr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("[coordinator] HTTP listening on %s", s.cfg.HTTPAddr)
			if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[coordinator] HTTP error: %v", err)
			}
		}()
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		if httpSrv != nil {
			_ = httpSrv.Shutdown(shutCtx)
		}
	}()

	s.store.AppendAudit("info", "coordinator_start", "", "coordinator started on "+s.cfg.ListenAddr)
	if s.cfg.UseTLS {
		log.Printf("[coordinator] HTTPS listening on %s (auto-renewing cert serial=%s)",
			s.cfg.ListenAddr, s.certs.ServerStatus().Serial)
		return srv.ListenAndServeTLS("", "")
	}
	log.Printf("[coordinator] HTTP listening on %s", s.cfg.ListenAddr)
	return srv.ListenAndServe()
}

// Handler builds the HTTP mux for testing or serving.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public & health endpoints
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /ca.crt", s.handleCACert)
	mux.HandleFunc("GET /api/stats", s.handlePublicStats)
	mux.HandleFunc("GET /api/cluster", s.handleCluster)
	mux.HandleFunc("GET /api/rpc/workers", s.handleRPCWorkers)
	s.registerRelayRoutes(mux)
	mux.HandleFunc("GET /api/catalog", s.handleCatalog)
	mux.HandleFunc("GET /api/catalog/files", s.handleCatalogFiles)

	// Node protocol endpoints
	mux.HandleFunc("POST /api/nodes/register", s.handleNodeRegister)
	mux.HandleFunc("POST /api/nodes/verify", s.handleNodeVerify)
	mux.HandleFunc("POST /api/nodes/heartbeat", s.handleNodeHeartbeat)
	mux.HandleFunc("POST /api/nodes/renew-cert", s.handleNodeRenewCert)
	mux.HandleFunc("POST /api/nodes/jobs/poll", s.handleNodeJobPoll)
	mux.HandleFunc("POST /api/nodes/jobs/{id}/result", s.handleNodeJobResult)

	// OpenAI-compatible gateway
	mux.HandleFunc("GET /v1/models", s.requireAPIKey(s.handleV1Models))
	mux.HandleFunc("POST /v1/chat/completions", s.requireAPIKey(s.handleV1ChatCompletions))

	// Admin Auth & API
	mux.HandleFunc("POST /api/admin/login", s.handleAdminLogin)
	mux.HandleFunc("POST /api/admin/logout", s.handleAdminLogout)
	mux.HandleFunc("GET /api/admin/me", s.requireAdmin(s.handleAdminMe))
	mux.HandleFunc("GET /api/admin/nodes", s.requireAdmin(s.handleAdminListNodes))
	mux.HandleFunc("POST /api/admin/nodes/{id}/ban", s.requireAdmin(s.handleAdminBanNode))
	mux.HandleFunc("POST /api/admin/nodes/{id}/unban", s.requireAdmin(s.handleAdminUnbanNode))
	mux.HandleFunc("POST /api/admin/nodes/{id}/challenge", s.requireAdmin(s.handleAdminChallengeNode))
	mux.HandleFunc("GET /api/admin/certs", s.requireAdmin(s.handleAdminListCerts))
	mux.HandleFunc("POST /api/admin/certs/renew-server", s.requireAdmin(s.handleAdminRenewServerCert))
	mux.HandleFunc("POST /api/admin/certs/{serial}/revoke", s.requireAdmin(s.handleAdminRevokeCert))
	mux.HandleFunc("GET /api/admin/audit", s.requireAdmin(s.handleAdminAudit))

	// Embedded dashboard
	sub, _ := fs.Sub(webFS, "web")
	fileServer := http.FileServer(http.FS(sub))
	mux.Handle("GET /", fileServer)

	return withCORS(mux)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	srvCert := s.certs.ServerStatus()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"name":         s.cfg.Name,
		"time":         time.Now().UTC(),
		"cert_serial":  srvCert.Serial,
		"cert_expires": srvCert.ExpiresAt,
	})
}

func (s *Server) handleCACert(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="meownet-ca.crt"`)
	_, _ = w.Write([]byte(s.certs.CACertPEM()))
}

func (s *Server) handlePublicStats(w http.ResponseWriter, _ *http.Request) {
	nodes := s.store.ListNodes()
	now := time.Now().UTC()

	var online, verified, flagged, banned, cpuCores int
	var ramMB, vramMB uint64
	modelSet := make(map[string]int)

	for _, n := range nodes {
		isOnline := now.Sub(n.LastSeen) <= onlineThreshold && n.Status != "banned"
		switch n.Status {
		case "verified":
			verified++
		case "flagged":
			flagged++
		case "banned":
			banned++
		}
		if isOnline {
			online++
			cpuCores += n.Hardware.CPUCores
			ramMB += n.Hardware.RAMTotalMB
			vramMB += n.Hardware.TotalVRAMMB
			for _, m := range n.Models {
				if m.Status == "running" || m.Status == "ready" {
					modelSet[m.ID]++
				}
			}
		}
	}

	standby, activeTunnels, relayBytes := s.RelayStats()
	writeJSON(w, http.StatusOK, map[string]any{
		"coordinator_name":      s.cfg.Name,
		"nodes_total":           len(nodes),
		"nodes_online":          online,
		"nodes_verified":        verified,
		"nodes_flagged":         flagged,
		"nodes_banned":          banned,
		"cpu_cores_total":       cpuCores,
		"ram_gb_total":          float64(ramMB) / 1024.0,
		"vram_gb_total":         float64(vramMB) / 1024.0,
		"available_models":      modelSet,
		"relay_standby_workers": standby,
		"relay_active_tunnels":  activeTunnels,
		"relay_bytes_total":     relayBytes,
		"server_cert":           s.certs.ServerStatus(),
	})
}

type clusterNode struct {
	NodeID         string             `json:"node_id"`
	DisplayName    string             `json:"display_name"`
	ModelID        string             `json:"model_id"`
	ModelStatus    string             `json:"model_status"`
	Status         string             `json:"status"`
	TrustScore     int                `json:"trust_score"`
	CPUCores       int                `json:"cpu_cores"`
	CPULoadPct     float64            `json:"cpu_load_pct"`
	CPUModel       string             `json:"cpu_model,omitempty"`
	RAMTotalMB     uint64             `json:"ram_total_mb"`
	RAMFreeMB      uint64             `json:"ram_free_mb"`
	RAMUsedPct     float64            `json:"ram_used_pct"`
	VRAMTotalMB    uint64             `json:"vram_total_mb"`
	VRAMUsedMB     uint64             `json:"vram_used_mb"`
	GPUUtilPct     float64            `json:"gpu_util_pct"`
	GPUs           []protocol.GPUInfo `json:"gpus,omitempty"`
	RequestsServed int64              `json:"requests_served"`
	LatencyMs      int64              `json:"latency_ms"`
	RPCAddr        string             `json:"rpc_addr,omitempty"`
	RPCActive      bool               `json:"rpc_active,omitempty"`
	LastSeen       string             `json:"last_seen"`
}

func (s *Server) handleCluster(w http.ResponseWriter, r *http.Request) {
	filterModel := strings.TrimSpace(r.URL.Query().Get("model"))
	nodes := s.store.ListNodes()
	now := time.Now().UTC()

	type modelGroup struct {
		ModelID        string        `json:"model_id"`
		NodesOnline    int           `json:"nodes_online"`
		RunningCount   int           `json:"running_count"`
		TotalCPU       int           `json:"total_cpu_cores"`
		TotalRAMGB     float64       `json:"total_ram_gb"`
		UsedRAMGB      float64       `json:"used_ram_gb"`
		RAMUsedPct     float64       `json:"ram_used_pct"`
		TotalVRAMGB    float64       `json:"total_vram_gb"`
		TotalRequests  int64         `json:"total_requests"`
		AvgLatencyMs   int64         `json:"avg_latency_ms"`
		Nodes          []clusterNode `json:"nodes"`
		latencySamples int64
		latencySum     int64
	}

	groups := make(map[string]*modelGroup)
	for _, n := range nodes {
		if now.Sub(n.LastSeen) > onlineThreshold || n.Status == "banned" {
			continue
		}
		ramTotal := n.Hardware.RAMTotalMB
		ramFree := n.Hardware.RAMFreeMB
		var ramUsed uint64
		if ramTotal > ramFree {
			ramUsed = ramTotal - ramFree
		}
		ramPct := 0.0
		if ramTotal > 0 {
			ramPct = float64(ramUsed) / float64(ramTotal) * 100.0
		}

		seenForNode := make(map[string]bool)
		addModel := func(modelID, mStatus string) {
			if modelID == "" || seenForNode[modelID] {
				return
			}
			if filterModel != "" && modelID != filterModel {
				return
			}
			seenForNode[modelID] = true
			g, ok := groups[modelID]
			if !ok {
				g = &modelGroup{ModelID: modelID, Nodes: []clusterNode{}}
				groups[modelID] = g
			}
			g.NodesOnline++
			if mStatus == "running" {
				g.RunningCount++
			}
			g.TotalCPU += n.Hardware.CPUCores
			g.TotalRAMGB += float64(ramTotal) / 1024.0
			g.UsedRAMGB += float64(ramUsed) / 1024.0
			g.TotalVRAMGB += float64(n.Hardware.TotalVRAMMB) / 1024.0
			g.TotalRequests += n.RequestsServed
			if n.LatencyMs > 0 {
				g.latencySum += n.LatencyMs
				g.latencySamples++
			}
			g.Nodes = append(g.Nodes, clusterNode{
				NodeID:         n.NodeID,
				DisplayName:    n.DisplayName,
				ModelID:        modelID,
				ModelStatus:    mStatus,
				Status:         n.Status,
				TrustScore:     n.TrustScore,
				CPUCores:       n.Hardware.CPUCores,
				CPULoadPct:     n.Hardware.CPULoadPct,
				CPUModel:       n.Hardware.CPUModel,
				RAMTotalMB:     ramTotal,
				RAMFreeMB:      ramFree,
				RAMUsedPct:     ramPct,
				VRAMTotalMB:    n.Hardware.TotalVRAMMB,
				VRAMUsedMB:     n.Hardware.VRAMUsedMB,
				GPUUtilPct:     n.Hardware.GPUUtilPct,
				GPUs:           n.Hardware.GPUs,
				RequestsServed: n.RequestsServed,
				LatencyMs:      n.LatencyMs,
				RPCAddr:        n.RPCAddr,
				RPCActive:      n.RPCActive,
				LastSeen:       n.LastSeen.Format(time.RFC3339),
			})
		}

		if n.ActiveModel != "" {
			addModel(n.ActiveModel, "running")
		}
		for _, m := range n.Models {
			if m.Status == "running" || m.Status == "ready" {
				addModel(m.ID, m.Status)
			}
		}
	}

	out := make([]*modelGroup, 0, len(groups))
	for _, g := range groups {
		if g.TotalRAMGB > 0 {
			g.RAMUsedPct = g.UsedRAMGB / g.TotalRAMGB * 100.0
		}
		if g.latencySamples > 0 {
			g.AvgLatencyMs = g.latencySum / g.latencySamples
		}
		out = append(out, g)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"model":    filterModel,
		"clusters": out,
	})
}

func (s *Server) handleRPCWorkers(w http.ResponseWriter, r *http.Request) {
	excludeID := strings.TrimSpace(r.URL.Query().Get("exclude"))
	nodes := s.store.ListNodes()
	now := time.Now().UTC()

	type rpcWorker struct {
		NodeID      string  `json:"node_id"`
		DisplayName string  `json:"display_name"`
		RPCAddr     string  `json:"rpc_addr"`
		CPUCores    int     `json:"cpu_cores"`
		RAMTotalGB  float64 `json:"ram_total_gb"`
		VRAMTotalGB float64 `json:"vram_total_gb"`
		TrustScore  int     `json:"trust_score"`
	}

	workers := make([]rpcWorker, 0)
	addrs := make([]string, 0)
	for _, n := range nodes {
		if now.Sub(n.LastSeen) > onlineThreshold || n.Status == "banned" {
			continue
		}
		if !n.RPCActive || n.RPCAddr == "" {
			continue
		}
		if excludeID != "" && n.NodeID == excludeID {
			continue
		}
		workers = append(workers, rpcWorker{
			NodeID:      n.NodeID,
			DisplayName: n.DisplayName,
			RPCAddr:     n.RPCAddr,
			CPUCores:    n.Hardware.CPUCores,
			RAMTotalGB:  float64(n.Hardware.RAMTotalMB) / 1024.0,
			VRAMTotalGB: float64(n.Hardware.TotalVRAMMB) / 1024.0,
			TrustScore:  n.TrustScore,
		})
		addrs = append(addrs, n.RPCAddr)
	}
	standby, active, bytesTotal := s.RelayStats()
	writeJSON(w, http.StatusOK, map[string]any{
		"workers":               workers,
		"rpc_list":              strings.Join(addrs, ","),
		"count":                 len(workers),
		"relay_standby_workers": standby,
		"relay_active_tunnels":  active,
		"relay_bytes_total":     bytesTotal,
	})
}

func resolveRPCAddr(rawAddr, fallbackIP string) string {
	addr := strings.TrimSpace(rawAddr)
	if addr == "" {
		return ""
	}
	if strings.HasPrefix(addr, ":") && fallbackIP != "" {
		return net.JoinHostPort(fallbackIP, strings.TrimPrefix(addr, ":"))
	}
	return addr
}

func (s *Server) handleCatalog(w http.ResponseWriter, r *http.Request) {
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	format := strings.TrimSpace(r.URL.Query().Get("format"))
	if format == "" {
		format = "all"
	}
	if query != "" || format != "all" {
		models, err := s.hf.SearchModels(r.Context(), query, format, 24)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"models": huggingface.CuratedModels(), "cached": true, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"models": models, "cached": false})
		return
	}

	s.mu.Lock()
	if len(s.catalog) > 0 && time.Since(s.catalogAt) < 10*time.Minute {
		cached := s.catalog
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"models": cached, "cached": true})
		return
	}
	s.mu.Unlock()

	models, err := s.hf.SearchModels(r.Context(), "", "all", 24)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"models": huggingface.CuratedModels(), "cached": true, "error": err.Error()})
		return
	}
	s.mu.Lock()
	s.catalog = models
	s.catalogAt = time.Now()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"models": models, "cached": false})
}

func (s *Server) handleCatalogFiles(w http.ResponseWriter, r *http.Request) {
	repo := strings.TrimSpace(r.URL.Query().Get("repo"))
	if repo == "" {
		writeError(w, http.StatusBadRequest, "missing repo parameter")
		return
	}
	files, err := s.hf.ListModelFiles(r.Context(), repo)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"repo": repo, "files": files})
}

func (s *Server) handleNodeRegister(w http.ResponseWriter, r *http.Request) {
	var req protocol.RegisterRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.NodeID == "" || req.PublicKeyPEM == "" {
		writeError(w, http.StatusBadRequest, "node_id and public_key_pem are required")
		return
	}

	if existing, ok := s.store.GetNode(req.NodeID); ok && existing.Status == "banned" {
		writeError(w, http.StatusForbidden, "node is banned")
		return
	}

	certPEM, certInfo, err := s.certs.IssueNodeCert(req.NodeID, req.DisplayName, req.PublicKeyPEM)
	if err != nil {
		writeError(w, http.StatusBadRequest, "issue cert: "+err.Error())
		return
	}

	rawToken := make([]byte, 24)
	_, _ = rand.Read(rawToken)
	token := hex.EncodeToString(rawToken)

	ch, err := antifraud.NewChallenge()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "generate challenge: "+err.Error())
		return
	}

	now := time.Now().UTC()
	ip := clientIP(r)
	rec := &protocol.NodeRecord{
		NodeID:        req.NodeID,
		DisplayName:   req.DisplayName,
		IP:            ip,
		EndpointURL:   strings.TrimRight(req.EndpointURL, "/"),
		RPCAddr:       resolveRPCAddr(req.RPCAddr, ip),
		RPCActive:     req.RPCActive,
		PublicKeyPEM:  req.PublicKeyPEM,
		TokenHash:     hashToken(token),
		Hardware:      req.Hardware,
		Models:        req.Models,
		Status:        "pending_verify",
		TrustScore:    50,
		CertSerial:    certInfo.Serial,
		CertExpiresAt: certInfo.ExpiresAt,
		LastSeen:      now,
		RegisteredAt:  now,
		Version:       req.Version,
	}
	if err := s.store.PutNode(rec); err != nil {
		writeError(w, http.StatusInternalServerError, "persist node: "+err.Error())
		return
	}

	s.mu.Lock()
	s.challenges[req.NodeID] = ch
	s.mu.Unlock()

	s.store.AppendAudit("info", "node_registered", req.NodeID,
		fmt.Sprintf("registered from %s (%d CPU, %d MB RAM, %d MB VRAM)",
			rec.IP, req.Hardware.CPUCores, req.Hardware.RAMTotalMB, req.Hardware.TotalVRAMMB))

	writeJSON(w, http.StatusOK, protocol.RegisterResponse{
		NodeID:          req.NodeID,
		Token:           token,
		TrustCertPEM:    certPEM,
		CACertPEM:       s.certs.CACertPEM(),
		CertSerial:      certInfo.Serial,
		CertExpiresAt:   certInfo.ExpiresAt,
		Challenge:       &ch,
		CoordinatorName: s.cfg.Name,
		TrustScore:      rec.TrustScore,
		Status:          rec.Status,
	})
}

func (s *Server) handleNodeVerify(w http.ResponseWriter, r *http.Request) {
	var sub protocol.ChallengeSubmission
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&sub); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	node, ok := s.store.GetNode(sub.NodeID)
	if !ok {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	if node.Status == "banned" {
		writeError(w, http.StatusForbidden, "node is banned")
		return
	}

	s.mu.Lock()
	ch, hasCh := s.challenges[sub.NodeID]
	if hasCh && ch.ID == sub.ChallengeID {
		delete(s.challenges, sub.NodeID)
	}
	s.mu.Unlock()
	if !hasCh || ch.ID != sub.ChallengeID {
		writeError(w, http.StatusBadRequest, "no matching challenge found")
		return
	}

	if err := antifraud.VerifyProofSignature(node.PublicKeyPEM, sub.Proof, sub.Signature); err != nil {
		node.Status = "flagged"
		node.TrustScore = 0
		node.FraudFlags = []string{"invalid_signature"}
		_ = s.store.PutNode(node)
		s.store.AppendAudit("critical", "fraud_invalid_sig", node.NodeID, err.Error())
		writeJSON(w, http.StatusOK, protocol.ChallengeVerdict{
			OK:          false,
			Status:      "flagged",
			TrustScore:  0,
			Flags:       node.FraudFlags,
			Explanation: err.Error(),
		})
		return
	}

	verdict := antifraud.Evaluate(ch, node, s.store.ListNodes(), sub.Proof)
	node.Status = verdict.Status
	node.TrustScore = verdict.TrustScore
	node.FraudFlags = verdict.Flags
	node.LastVerified = time.Now().UTC()
	node.LastSeen = node.LastVerified
	_ = s.store.PutNode(node)

	level := "info"
	if !verdict.OK {
		level = "warn"
	}
	s.store.AppendAudit(level, "node_verified", node.NodeID,
		fmt.Sprintf("status=%s score=%d flags=%v %s", verdict.Status, verdict.TrustScore, verdict.Flags, verdict.Explanation))
	writeJSON(w, http.StatusOK, verdict)
}

func (s *Server) handleNodeHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req protocol.HeartbeatRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	node, ok := s.store.GetNode(req.NodeID)
	if !ok {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	if !s.verifyNodeToken(r, node) {
		writeError(w, http.StatusUnauthorized, "invalid node token")
		return
	}
	if node.Status == "banned" {
		writeJSON(w, http.StatusOK, protocol.HeartbeatResponse{
			OK:              false,
			Status:          "banned",
			TrustScore:      0,
			Message:         "node is banned by coordinator",
			CoordinatorTime: time.Now().UTC(),
		})
		return
	}

	node.Hardware = req.Hardware
	node.Models = req.Models
	node.ActiveModel = req.ActiveModel
	if req.EndpointURL != "" {
		node.EndpointURL = strings.TrimRight(req.EndpointURL, "/")
	}
	node.UptimeSec = req.UptimeSec
	node.IP = clientIP(r)
	node.RPCActive = req.RPCActive
	if req.RPCAddr != "" {
		node.RPCAddr = resolveRPCAddr(req.RPCAddr, node.IP)
	}
	node.LastSeen = time.Now().UTC()
	_ = s.store.PutNode(node)

	var nextChallenge *protocol.Challenge
	if node.LastVerified.IsZero() || time.Since(node.LastVerified) > reverifyAfter {
		s.mu.Lock()
		if existing, exists := s.challenges[node.NodeID]; !exists || time.Now().UTC().After(existing.ExpiresAt) {
			if ch, err := antifraud.NewChallenge(); err == nil {
				s.challenges[node.NodeID] = ch
				nextChallenge = &ch
			}
		}
		s.mu.Unlock()
	}

	renewCert := time.Until(node.CertExpiresAt) <= certRenewBefore || node.CertRevoked

	writeJSON(w, http.StatusOK, protocol.HeartbeatResponse{
		OK:              true,
		Status:          node.Status,
		TrustScore:      node.TrustScore,
		RenewCert:       renewCert,
		Challenge:       nextChallenge,
		CoordinatorTime: time.Now().UTC(),
	})
}

func (s *Server) handleNodeRenewCert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	node, ok := s.store.GetNode(body.NodeID)
	if !ok {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	if !s.verifyNodeToken(r, node) || node.Status == "banned" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	certPEM, info, err := s.certs.IssueNodeCert(node.NodeID, node.DisplayName, node.PublicKeyPEM)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	node.CertSerial = info.Serial
	node.CertExpiresAt = info.ExpiresAt
	node.CertRevoked = false
	_ = s.store.PutNode(node)

	writeJSON(w, http.StatusOK, map[string]any{
		"trust_cert_pem":  certPEM,
		"cert_serial":     info.Serial,
		"cert_expires_at": info.ExpiresAt,
	})
}

func (s *Server) handleV1Models(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().UTC()
	seen := make(map[string]map[string]any)
	add := func(id string, created int64) {
		if id == "" {
			return
		}
		if _, ok := seen[id]; !ok {
			seen[id] = map[string]any{
				"id":       id,
				"object":   "model",
				"created":  created,
				"owned_by": "meownet",
			}
		}
	}
	for _, n := range s.store.ListNodes() {
		if n.Status != "verified" || now.Sub(n.LastSeen) > onlineThreshold {
			continue
		}
		if n.ActiveModel != "" {
			add(n.ActiveModel, n.LastSeen.Unix())
		}
		for _, m := range n.Models {
			if m.Status == "running" {
				add(m.ID, n.LastSeen.Unix())
			}
		}
	}
	data := make([]map[string]any, 0, len(seen))
	for _, item := range seen {
		data = append(data, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data})
}

func (s *Server) handleNodeJobPoll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil || body.NodeID == "" {
		writeError(w, http.StatusBadRequest, "node_id is required")
		return
	}
	node, ok := s.store.GetNode(body.NodeID)
	if !ok {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	if !s.verifyNodeToken(r, node) || node.Status == "banned" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// Keep node marked online while long-polling.
	node.LastSeen = time.Now().UTC()
	_ = s.store.PutNode(node)

	ch := s.getOrCreateJobQueue(node.NodeID)
	timer := time.NewTimer(25 * time.Second)
	defer timer.Stop()

	select {
	case job := <-ch:
		writeJSON(w, http.StatusOK, job)
	case <-timer.C:
		w.WriteHeader(http.StatusNoContent)
	case <-r.Context().Done():
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleNodeJobResult(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	var res protocol.InferenceJobResult
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&res); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if res.JobID == "" {
		res.JobID = jobID
	}

	s.mu.Lock()
	ch, ok := s.jobResults[res.JobID]
	if ok {
		delete(s.jobResults, res.JobID)
	}
	s.mu.Unlock()
	if !ok {
		writeError(w, http.StatusNotFound, "job expired or not found")
		return
	}
	select {
	case ch <- res:
	default:
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) getOrCreateJobQueue(nodeID string) chan protocol.InferenceJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.jobQueues[nodeID]
	if !ok {
		ch = make(chan protocol.InferenceJob, 16)
		s.jobQueues[nodeID] = ch
	}
	return ch
}

func (s *Server) handleV1ChatCompletions(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read body")
		return
	}
	var payload struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(raw, &payload)

	target := s.pickNodeForModel(payload.Model)
	if target == nil {
		writeError(w, http.StatusServiceUnavailable, "no verified online node is serving model: "+payload.Model)
		return
	}

	start := time.Now()
	if target.EndpointURL != "" {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target.EndpointURL+"/v1/chat/completions", bytes.NewReader(raw))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			client := &http.Client{Transport: &http.Transport{ResponseHeaderTimeout: 5 * time.Minute}}
			resp, err := client.Do(req)
			if err == nil {
				defer resp.Body.Close()
				target.RequestsServed++
				target.LatencyMs = time.Since(start).Milliseconds()
				_ = s.store.PutNode(target)
				ct := resp.Header.Get("Content-Type")
				if ct != "" {
					w.Header().Set("Content-Type", ct)
				}
				if strings.Contains(strings.ToLower(ct), "text/event-stream") {
					w.Header().Set("Cache-Control", "no-cache")
					w.Header().Set("X-Accel-Buffering", "no")
				}
				w.WriteHeader(resp.StatusCode)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
					buf := make([]byte, 4096)
					for {
						n, rErr := resp.Body.Read(buf)
						if n > 0 {
							_, _ = w.Write(buf[:n])
							fl.Flush()
						}
						if rErr != nil {
							break
						}
					}
					return
				}
				_, _ = io.Copy(w, resp.Body)
				return
			}
		}
	}

	// Route via outbound reverse-tunnel job queue (works behind NAT with no port forwarding).
	jobIDBytes := make([]byte, 12)
	_, _ = rand.Read(jobIDBytes)
	jobID := hex.EncodeToString(jobIDBytes)

	resCh := make(chan protocol.InferenceJobResult, 1)
	s.mu.Lock()
	s.jobResults[jobID] = resCh
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.jobResults, jobID)
		s.mu.Unlock()
	}()

	job := protocol.InferenceJob{
		ID:      jobID,
		Model:   payload.Model,
		Method:  http.MethodPost,
		Path:    "/v1/chat/completions",
		Body:    string(raw),
		Created: time.Now().UTC().Unix(),
	}
	queue := s.getOrCreateJobQueue(target.NodeID)
	select {
	case queue <- job:
	default:
		writeError(w, http.StatusServiceUnavailable, "node job queue is full")
		return
	}

	timer := time.NewTimer(120 * time.Second)
	defer timer.Stop()

	select {
	case res := <-resCh:
		target.RequestsServed++
		target.LatencyMs = time.Since(start).Milliseconds()
		_ = s.store.PutNode(target)
		if res.Error != "" {
			writeError(w, http.StatusBadGateway, res.Error)
			return
		}
		ct := res.ContentType
		if ct == "" {
			ct = "application/json"
		}
		w.Header().Set("Content-Type", ct)
		code := res.StatusCode
		if code <= 0 {
			code = http.StatusOK
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, res.Body)
	case <-timer.C:
		writeError(w, http.StatusGatewayTimeout, "timed out waiting for node inference response")
	case <-r.Context().Done():
		return
	}
}

func (s *Server) pickNodeForModel(modelID string) *protocol.NodeRecord {
	now := time.Now().UTC()
	var candidates []protocol.NodeRecord
	for _, n := range s.store.ListNodes() {
		if n.Status != "verified" || now.Sub(n.LastSeen) > onlineThreshold {
			continue
		}
		if modelID == "" {
			if n.ActiveModel != "" {
				candidates = append(candidates, n)
			}
			continue
		}
		if n.ActiveModel == modelID {
			candidates = append(candidates, n)
			continue
		}
		for _, m := range n.Models {
			if m.Status == "running" && m.ID == modelID {
				candidates = append(candidates, n)
				break
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].TrustScore != candidates[j].TrustScore {
			return candidates[i].TrustScore > candidates[j].TrustScore
		}
		return candidates[i].RequestsServed < candidates[j].RequestsServed
	})
	picked := candidates[0]
	return &picked
}

func (s *Server) handleAdminListNodes(w http.ResponseWriter, _ *http.Request) {
	nodes := s.store.ListNodes()
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i].LastSeen.After(nodes[j].LastSeen)
	})
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (s *Server) handleAdminBanNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	node, ok := s.store.GetNode(id)
	if !ok {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	node.Status = "banned"
	node.CertRevoked = true
	node.TrustScore = 0
	_ = s.store.PutNode(node)
	if node.CertSerial != "" {
		_ = s.certs.Revoke(node.CertSerial, "node banned by admin")
	}
	s.store.AppendAudit("warn", "node_banned", id, "banned by administrator")
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleAdminUnbanNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	node, ok := s.store.GetNode(id)
	if !ok {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	node.Status = "pending_verify"
	node.TrustScore = 50
	node.FraudFlags = nil
	_ = s.store.PutNode(node)
	s.store.AppendAudit("info", "node_unbanned", id, "unbanned by administrator")
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleAdminChallengeNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.store.GetNode(id); !ok {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	ch, err := antifraud.NewChallenge()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.mu.Lock()
	s.challenges[id] = ch
	s.mu.Unlock()
	s.store.AppendAudit("info", "challenge_queued", id, "manual anti-fraud re-check queued")
	writeJSON(w, http.StatusOK, ch)
}

func (s *Server) handleAdminListCerts(w http.ResponseWriter, _ *http.Request) {
	certs := s.certs.ListCerts()
	sort.Slice(certs, func(i, j int) bool {
		return certs[i].IssuedAt.After(certs[j].IssuedAt)
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"server": s.certs.ServerStatus(),
		"certs":  certs,
	})
}

func (s *Server) handleAdminRenewServerCert(w http.ResponseWriter, _ *http.Request) {
	if err := s.certs.RenewServerCert(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.certs.ServerStatus())
}

func (s *Server) handleAdminRevokeCert(w http.ResponseWriter, r *http.Request) {
	serial := r.PathValue("serial")
	if err := s.certs.Revoke(serial, "revoked by admin"); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "serial": serial})
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"events": s.store.ListAudit(200)})
}

const adminSessionCookie = "meownet_admin_session"
const adminSessionTTL = 7 * 24 * time.Hour

func (s *Server) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token    string `json:"token"`
		Remember bool   `json:"remember"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	token := strings.TrimSpace(body.Token)
	if subtle.ConstantTimeCompare([]byte(token), []byte(s.adminToken)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid admin token")
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	sid := hex.EncodeToString(raw)
	ttl := 12 * time.Hour
	maxAge := 0
	if body.Remember {
		ttl = adminSessionTTL
		maxAge = int(adminSessionTTL.Seconds())
	}
	s.mu.Lock()
	s.sessions[sid] = time.Now().Add(ttl)
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     adminSessionCookie,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   maxAge,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(adminSessionCookie); err == nil && c.Value != "" {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     adminSessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminMe(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) hasValidSession(r *http.Request) bool {
	c, err := r.Cookie(adminSessionCookie)
	if err != nil || c.Value == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[c.Value]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.sessions, c.Value)
		return false
	}
	return true
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.hasValidSession(r) {
			next(w, r)
			return
		}
		auth := r.Header.Get("Authorization")
		token := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(token), []byte(s.adminToken)) != 1 {
			writeError(w, http.StatusUnauthorized, "admin authentication required")
			return
		}
		next(w, r)
	}
}

func (s *Server) requireAPIKey(next http.HandlerFunc) http.HandlerFunc {
	apiKey := strings.TrimSpace(s.cfg.APIKey)
	if apiKey == "" {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		// Allow logged-in admin dashboard playground requests without typing the API key.
		if s.hasValidSession(r) {
			next(w, r)
			return
		}
		auth := r.Header.Get("Authorization")
		token := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(token), []byte(apiKey)) == 1 ||
			subtle.ConstantTimeCompare([]byte(token), []byte(s.adminToken)) == 1 {
			next(w, r)
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid or missing API key")
	}
}

func (s *Server) verifyNodeToken(r *http.Request, node *protocol.NodeRecord) bool {
	auth := r.Header.Get("Authorization")
	token := strings.TrimPrefix(auth, "Bearer ")
	if token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hashToken(token)), []byte(node.TokenHash)) == 1
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func clientIP(r *http.Request) string {
	if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
		return strings.TrimSpace(strings.Split(xf, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
