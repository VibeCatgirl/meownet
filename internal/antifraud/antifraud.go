// Package antifraud implements proof-of-capability challenges, signature
// verification, benchmark execution, and anomaly/Sybil scoring for nodes.
package antifraud

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"meownet/internal/protocol"
)

const (
	defaultCPUIterations = 120000
	defaultRAMAllocMB    = 64
	challengeTTL         = 2 * time.Minute
	minTrustToServe      = 50
)

// NewChallenge creates a fresh randomized anti-spoofing challenge.
func NewChallenge() (protocol.Challenge, error) {
	nonceBytes := make([]byte, 24)
	if _, err := rand.Read(nonceBytes); err != nil {
		return protocol.Challenge{}, err
	}
	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return protocol.Challenge{}, err
	}
	return protocol.Challenge{
		ID:             hex.EncodeToString(idBytes),
		Nonce:          hex.EncodeToString(nonceBytes),
		CPUIterations:  defaultCPUIterations,
		RAMAllocMB:     defaultRAMAllocMB,
		DifficultyBits: 8,
		ExpiresAt:      time.Now().UTC().Add(challengeTTL),
	}, nil
}

// ComputeProof runs the CPU + RAM verification challenge on a node.
func ComputeProof(ch protocol.Challenge, hw protocol.HardwareInfo) protocol.ChallengeResult {
	threads := runtime.NumCPU()
	if threads < 1 {
		threads = 1
	}

	// Deterministic CPU challenge: iterative SHA-256 chain bound to nonce.
	cpuStart := time.Now()
	cpuHash := computeCPUChain(ch.Nonce, ch.CPUIterations)
	cpuMs := time.Since(cpuStart).Milliseconds()
	if cpuMs < 1 {
		cpuMs = 1
	}
	cpuOps := float64(ch.CPUIterations) / (float64(cpuMs) / 1000.0)

	// RAM allocation & bandwidth challenge: allocate, fill deterministically, hash.
	allocMB := ch.RAMAllocMB
	if allocMB < 16 {
		allocMB = 16
	}
	// Never try to allocate more than half of reported free RAM.
	if hw.RAMFreeMB > 0 && uint64(allocMB) > hw.RAMFreeMB/2 {
		allocMB = int(hw.RAMFreeMB / 2)
		if allocMB < 8 {
			allocMB = 8
		}
	}
	ramStart := time.Now()
	ramChecksum, actualBytes := computeRAMBenchmark(ch.Nonce, allocMB)
	ramMs := time.Since(ramStart).Milliseconds()
	if ramMs < 1 {
		ramMs = 1
	}
	writeMBps := (float64(actualBytes) / (1024 * 1024)) / (float64(ramMs) / 1000.0)

	// No native GPU compute challenge is implemented in pure Go; do not mark GPU as cryptographically verified.
	gpuVerified := false

	return protocol.ChallengeResult{
		ChallengeID:   ch.ID,
		Nonce:         ch.Nonce,
		CPUHashHex:    cpuHash,
		CPUMs:         cpuMs,
		CPUThreads:    threads,
		CPUOpsPerSec:  cpuOps,
		RAMChecksum:   ramChecksum,
		RAMAllocMB:    allocMB,
		RAMWriteMBps:  writeMBps,
		RAMMs:         ramMs,
		GPUVerified:   gpuVerified,
		GPUMemoryMB:   hw.TotalVRAMMB,
		TimestampUnix: time.Now().UTC().Unix(),
	}
}

// SignProof signs the canonical JSON representation of a ChallengeResult with the node's ECDSA private key.
func SignProof(priv *ecdsa.PrivateKey, proof protocol.ChallengeResult) (string, error) {
	payload, err := json.Marshal(proof)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sig), nil
}

// VerifyProofSignature verifies the ECDSA signature on a ChallengeResult.
func VerifyProofSignature(pubKeyPEM string, proof protocol.ChallengeResult, sigHex string) error {
	block, _ := pem.Decode([]byte(pubKeyPEM))
	if block == nil {
		return errors.New("invalid public key PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("expected ECDSA public key")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	payload, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(ecPub, digest[:], sig) {
		return errors.New("invalid challenge signature")
	}
	return nil
}

// Evaluate computes the anti-fraud verdict and trust score (0-100) for a node submission.
func Evaluate(
	ch protocol.Challenge,
	node *protocol.NodeRecord,
	allNodes []protocol.NodeRecord,
	proof protocol.ChallengeResult,
) protocol.ChallengeVerdict {
	score := 100
	var flags []string
	var reasons []string

	if time.Now().UTC().After(ch.ExpiresAt) {
		return protocol.ChallengeVerdict{
			OK:          false,
			Status:      "flagged",
			TrustScore:  20,
			Flags:       []string{"challenge_expired"},
			Explanation: "Challenge expired before submission",
		}
	}
	if proof.Nonce != ch.Nonce || proof.ChallengeID != ch.ID {
		return protocol.ChallengeVerdict{
			OK:          false,
			Status:      "flagged",
			TrustScore:  0,
			Flags:       []string{"nonce_mismatch"},
			Explanation: "Challenge nonce or ID mismatch",
		}
	}

	// Verify exact CPU SHA-256 chain output to prevent fake/bypassed benchmarks.
	expectedCPU := computeCPUChain(ch.Nonce, ch.CPUIterations)
	if proof.CPUHashHex != expectedCPU {
		return protocol.ChallengeVerdict{
			OK:          false,
			Status:      "flagged",
			TrustScore:  0,
			Flags:       []string{"cpu_proof_invalid"},
			Explanation: "CPU hash chain proof does not match expected digest",
		}
	}

	// Verify RAM checksum for the claimed allocation size.
	expectedRAM, _ := computeRAMBenchmark(ch.Nonce, proof.RAMAllocMB)
	if proof.RAMChecksum != expectedRAM {
		return protocol.ChallengeVerdict{
			OK:          false,
			Status:      "flagged",
			TrustScore:  0,
			Flags:       []string{"ram_proof_invalid"},
			Explanation: "RAM checksum proof does not match expected digest",
		}
	}

	// Anomaly checks against reported hardware claims.
	if node.Hardware.CPUCores > 128 {
		score -= 25
		flags = append(flags, "cpu_cores_extreme")
		reasons = append(reasons, fmt.Sprintf("reported %d CPU cores is unusually high", node.Hardware.CPUCores))
	}
	if proof.CPUThreads > 0 && node.Hardware.CPUCores > 0 && proof.CPUThreads != node.Hardware.CPUCores {
		score -= 30
		flags = append(flags, "cpu_core_mismatch")
		reasons = append(reasons, fmt.Sprintf("runtime threads (%d) != reported cores (%d)", proof.CPUThreads, node.Hardware.CPUCores))
	}
	if proof.RAMWriteMBps < 20 {
		score -= 20
		flags = append(flags, "ram_bandwidth_low")
		reasons = append(reasons, fmt.Sprintf("measured RAM throughput %.1f MB/s is suspiciously low", proof.RAMWriteMBps))
	}
	if node.Hardware.RAMTotalMB > 1024*1024 { // > 1 TB
		score -= 20
		flags = append(flags, "ram_extreme")
		reasons = append(reasons, "reported RAM exceeds 1 TB")
	}
	if proof.RAMAllocMB < ch.RAMAllocMB/2 && node.Hardware.RAMFreeMB > uint64(ch.RAMAllocMB*4) {
		score -= 25
		flags = append(flags, "ram_underallocated")
		reasons = append(reasons, "node allocated less RAM than requested despite claiming ample free RAM")
	}

	// Sybil / duplicate fingerprint detection.
	sameFingerprint := 0
	sameIP := 0
	for _, other := range allNodes {
		if other.NodeID == node.NodeID || other.Status == "banned" {
			continue
		}
		if node.Hardware.Fingerprint != "" && other.Hardware.Fingerprint == node.Hardware.Fingerprint {
			sameFingerprint++
		}
		if node.IP != "" && other.IP == node.IP {
			sameIP++
		}
	}
	if sameFingerprint > 0 {
		score -= 45
		flags = append(flags, "duplicate_hardware_fingerprint")
		reasons = append(reasons, fmt.Sprintf("%d other active node(s) share the exact hardware fingerprint", sameFingerprint))
	}
	if sameIP >= 3 {
		score -= 20
		flags = append(flags, "high_ip_density")
		reasons = append(reasons, fmt.Sprintf("%d other active node(s) share IP %s", sameIP, node.IP))
	}

	// Check impossible GPU VRAM claims.
	for _, gpu := range node.Hardware.GPUs {
		if gpu.VRAMMB > 256*1024 {
			score -= 30
			flags = append(flags, "gpu_vram_extreme")
			reasons = append(reasons, fmt.Sprintf("GPU %s claims %d MB VRAM", gpu.Name, gpu.VRAMMB))
		}
	}

	if score < 0 {
		score = 0
	}
	status := "verified"
	ok := true
	if score < minTrustToServe {
		status = "flagged"
		ok = false
	}

	return protocol.ChallengeVerdict{
		OK:          ok,
		Status:      status,
		TrustScore:  score,
		Flags:       flags,
		Explanation: strings.Join(reasons, "; "),
	}
}

func computeCPUChain(nonce string, iterations int) string {
	h := sha256.Sum256([]byte(nonce))
	for i := 0; i < iterations; i++ {
		h = sha256.Sum256(h[:])
	}
	return hex.EncodeToString(h[:])
}

func computeRAMBenchmark(nonce string, allocMB int) (string, int) {
	// Stride writes across allocated memory pages to defeat trivial caching.
	size := allocMB * 1024 * 1024
	buf := make([]byte, size)
	seed := sha256.Sum256([]byte("ram:" + nonce))
	step := 4096 // 4 KiB page stride
	for offset := 0; offset+8 <= size; offset += step {
		val := binary.LittleEndian.Uint64(seed[:8]) ^ uint64(offset)
		binary.LittleEndian.PutUint64(buf[offset:offset+8], val)
	}
	// Hash sampled positions across the entire buffer.
	hasher := sha256.New()
	hasher.Write(seed[:])
	for offset := 0; offset+8 <= size; offset += step * 16 {
		hasher.Write(buf[offset : offset+8])
	}
	return hex.EncodeToString(hasher.Sum(nil)), size
}
