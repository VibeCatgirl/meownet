// Package protocol defines shared wire types between MeowNet nodes and coordinator.
package protocol

import "time"

// HardwareInfo captures the hardware specifications reported by a node.
type HardwareInfo struct {
	Hostname      string    `json:"hostname"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	CPUModel      string    `json:"cpu_model"`
	CPUCores      int       `json:"cpu_cores"`
	CPULoadPct    float64   `json:"cpu_load_pct"`
	RAMTotalMB    uint64    `json:"ram_total_mb"`
	RAMFreeMB     uint64    `json:"ram_free_mb"`
	DiskFreeGB    uint64    `json:"disk_free_gb"`
	GPUs          []GPUInfo `json:"gpus"`
	Fingerprint   string    `json:"fingerprint"`
	TotalVRAMMB   uint64    `json:"total_vram_mb"`
	VRAMUsedMB    uint64    `json:"vram_used_mb"`
	GPUUtilPct    float64   `json:"gpu_util_pct"`
	RuntimeEngine string    `json:"runtime_engine"`
}

// GPUInfo represents a single GPU device detected on a node.
type GPUInfo struct {
	Name       string  `json:"name"`
	VRAMMB     uint64  `json:"vram_mb"`
	VRAMUsedMB uint64  `json:"vram_used_mb,omitempty"`
	UtilPct    float64 `json:"util_pct,omitempty"`
	UUID       string  `json:"uuid,omitempty"`
	Driver     string  `json:"driver,omitempty"`
	Vendor     string  `json:"vendor"`
}

// ModelInfo describes a model hosted or downloadable on a node.
type ModelInfo struct {
	ID         string `json:"id"`
	RepoID     string `json:"repo_id"`
	Filename   string `json:"filename"`
	Format     string `json:"format,omitempty"` // gguf, safetensors
	Quant      string `json:"quant,omitempty"`
	SizeBytes  int64  `json:"size_bytes"`
	LocalPath  string `json:"local_path,omitempty"`
	Status     string `json:"status"` // available, downloading, ready, running, error
	Port       int    `json:"port,omitempty"`
	BackendURL string `json:"backend_url,omitempty"`
}

// RegisterRequest is sent by a node to join the coordinator network.
type RegisterRequest struct {
	NodeID       string       `json:"node_id"`
	DisplayName  string       `json:"display_name"`
	EndpointURL  string       `json:"endpoint_url"`
	RPCAddr      string       `json:"rpc_addr,omitempty"`
	RPCActive    bool         `json:"rpc_active,omitempty"`
	PublicKeyPEM string       `json:"public_key_pem"`
	Hardware     HardwareInfo `json:"hardware"`
	Models       []ModelInfo  `json:"models"`
	Version      string       `json:"version"`
}

// RegisterResponse contains the issued trust certificate and initial anti-fraud challenge.
type RegisterResponse struct {
	NodeID          string     `json:"node_id"`
	Token           string     `json:"token"`
	TrustCertPEM    string     `json:"trust_cert_pem"`
	CACertPEM       string     `json:"ca_cert_pem"`
	CertSerial      string     `json:"cert_serial"`
	CertExpiresAt   time.Time  `json:"cert_expires_at"`
	Challenge       *Challenge `json:"challenge,omitempty"`
	CoordinatorName string     `json:"coordinator_name"`
	TrustScore      int        `json:"trust_score"`
	Status          string     `json:"status"` // pending_verify, verified, flagged, banned
}

// HeartbeatRequest updates node telemetry and active models periodically.
type HeartbeatRequest struct {
	NodeID      string       `json:"node_id"`
	EndpointURL string       `json:"endpoint_url"`
	RPCAddr     string       `json:"rpc_addr,omitempty"`
	RPCActive   bool         `json:"rpc_active,omitempty"`
	Hardware    HardwareInfo `json:"hardware"`
	Models      []ModelInfo  `json:"models"`
	ActiveModel string       `json:"active_model,omitempty"`
	UptimeSec   int64        `json:"uptime_sec"`
}

// HeartbeatResponse returns coordinator directives (e.g. re-verify or cert renewal).
type HeartbeatResponse struct {
	OK              bool       `json:"ok"`
	Status          string     `json:"status"`
	TrustScore      int        `json:"trust_score"`
	RenewCert       bool       `json:"renew_cert"`
	Challenge       *Challenge `json:"challenge,omitempty"`
	Message         string     `json:"message,omitempty"`
	CoordinatorTime time.Time  `json:"coordinator_time"`
}

// Challenge is an anti-spoofing hardware verification challenge issued by the coordinator.
type Challenge struct {
	ID             string    `json:"id"`
	Nonce          string    `json:"nonce"`
	CPUIterations  int       `json:"cpu_iterations"`
	RAMAllocMB     int       `json:"ram_alloc_mb"`
	DifficultyBits int       `json:"difficulty_bits"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// ChallengeSubmission contains a node's proof-of-capability results signed by its key.
type ChallengeSubmission struct {
	NodeID      string          `json:"node_id"`
	ChallengeID string          `json:"challenge_id"`
	Proof       ChallengeResult `json:"proof"`
	Signature   string          `json:"signature"`
}

// ChallengeResult holds measured hardware benchmark metrics for anti-fraud scoring.
type ChallengeResult struct {
	ChallengeID   string  `json:"challenge_id"`
	Nonce         string  `json:"nonce"`
	CPUHashHex    string  `json:"cpu_hash_hex"`
	CPUMs         int64   `json:"cpu_ms"`
	CPUThreads    int     `json:"cpu_threads"`
	CPUOpsPerSec  float64 `json:"cpu_ops_per_sec"`
	RAMChecksum   string  `json:"ram_checksum"`
	RAMAllocMB    int     `json:"ram_alloc_mb"`
	RAMWriteMBps  float64 `json:"ram_write_mbps"`
	RAMMs         int64   `json:"ram_ms"`
	GPUVerified   bool    `json:"gpu_verified"`
	GPUMemoryMB   uint64  `json:"gpu_memory_mb"`
	TimestampUnix int64   `json:"timestamp_unix"`
}

// ChallengeVerdict is the coordinator's assessment of a verification submission.
type ChallengeVerdict struct {
	OK          bool     `json:"ok"`
	Status      string   `json:"status"`
	TrustScore  int      `json:"trust_score"`
	Flags       []string `json:"flags,omitempty"`
	Explanation string   `json:"explanation,omitempty"`
}

// NodeRecord is the coordinator's persisted view of a registered node.
type NodeRecord struct {
	NodeID         string       `json:"node_id"`
	DisplayName    string       `json:"display_name"`
	IP             string       `json:"ip"`
	EndpointURL    string       `json:"endpoint_url"`
	RPCAddr        string       `json:"rpc_addr,omitempty"`
	RPCActive      bool         `json:"rpc_active,omitempty"`
	PublicKeyPEM   string       `json:"public_key_pem"`
	TokenHash      string       `json:"-"`
	Hardware       HardwareInfo `json:"hardware"`
	Models         []ModelInfo  `json:"models"`
	ActiveModel    string       `json:"active_model,omitempty"`
	Status         string       `json:"status"` // pending_verify, verified, flagged, banned
	TrustScore     int          `json:"trust_score"`
	FraudFlags     []string     `json:"fraud_flags,omitempty"`
	CertSerial     string       `json:"cert_serial"`
	CertExpiresAt  time.Time    `json:"cert_expires_at"`
	CertRevoked    bool         `json:"cert_revoked"`
	LastSeen       time.Time    `json:"last_seen"`
	LastVerified   time.Time    `json:"last_verified"`
	RegisteredAt   time.Time    `json:"registered_at"`
	UptimeSec      int64        `json:"uptime_sec"`
	RequestsServed int64        `json:"requests_served"`
	LatencyMs      int64        `json:"latency_ms"`
	Version        string       `json:"version"`
}

// CertInfo describes a managed certificate in the coordinator CA.
type CertInfo struct {
	Serial       string    `json:"serial"`
	Subject      string    `json:"subject"`
	Kind         string    `json:"kind"` // ca, server, node
	NodeID       string    `json:"node_id,omitempty"`
	IssuedAt     time.Time `json:"issued_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Revoked      bool      `json:"revoked"`
	RevokedAt    time.Time `json:"revoked_at,omitempty"`
	RevokeReason string    `json:"revoke_reason,omitempty"`
	RenewCount   int       `json:"renew_count"`
}

// AuditEvent records security, certificate, and anti-fraud events.
type AuditEvent struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"` // info, warn, critical
	Type    string    `json:"type"`
	NodeID  string    `json:"node_id,omitempty"`
	Message string    `json:"message"`
}

// HFModel represents a discoverable Hugging Face GGUF repository.
type HFModel struct {
	ID            string   `json:"id"`
	Author        string   `json:"author"`
	Name          string   `json:"name"`
	Downloads     int      `json:"downloads"`
	Likes         int      `json:"likes"`
	Tags          []string `json:"tags"`
	LastModified  string   `json:"last_modified"`
	PipelineTag   string   `json:"pipeline_tag,omitempty"`
	Format        string   `json:"format,omitempty"` // gguf, safetensors
	RecommendedMB uint64   `json:"recommended_mb,omitempty"`
}

// HFFile represents a downloadable GGUF file inside a Hugging Face repository.
type HFFile struct {
	Filename    string `json:"filename"`
	SizeBytes   int64  `json:"size_bytes"`
	Quant       string `json:"quant"`
	Format      string `json:"format,omitempty"` // gguf, safetensors
	DownloadURL string `json:"download_url"`
}

// DownloadProgress captures live progress for an active model download.
type DownloadProgress struct {
	ID           string  `json:"id"`
	RepoID       string  `json:"repo_id"`
	Filename     string  `json:"filename"`
	DestPath     string  `json:"dest_path"`
	BytesDone    int64   `json:"bytes_done"`
	BytesTotal   int64   `json:"bytes_total"`
	Percent      float64 `json:"percent"`
	SpeedBps     float64 `json:"speed_bps"`
	ETASeconds   int64   `json:"eta_seconds"`
	Status       string  `json:"status"` // queued, downloading, completed, failed, cancelled
	Error        string  `json:"error,omitempty"`
	AutoStart    bool    `json:"auto_start"`
	StartedAt    int64   `json:"started_at"`
	FinishedAt   int64   `json:"finished_at,omitempty"`
}

// InferenceJob is dispatched from the coordinator to a NAT'd node via outbound long-polling.
type InferenceJob struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Body    string `json:"body"`
	Created int64  `json:"created"`
}

// InferenceJobResult is posted back by the node after executing an InferenceJob locally.
type InferenceJobResult struct {
	JobID       string `json:"job_id"`
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Error       string `json:"error,omitempty"`
}
