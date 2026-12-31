package coordinator_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"meownet/internal/antifraud"
	"meownet/internal/coordinator"
	"meownet/internal/protocol"
)

func TestNodeRegisterVerifyAndAntiFraud(t *testing.T) {
	dir := t.TempDir()
	srv, err := coordinator.NewServer(coordinator.Config{
		DataDir:    dir,
		Name:       "Test Coord",
		PublicSANs: []string{"127.0.0.1"},
		UseTLS:     false,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	hw := protocol.HardwareInfo{
		Hostname:    "test-box",
		OS:          "linux",
		Arch:        "amd64",
		CPUModel:    "Test CPU",
		CPUCores:    4,
		RAMTotalMB:  16384,
		RAMFreeMB:   8192,
		Fingerprint: "fp-unique-1",
	}

	regBody, _ := json.Marshal(protocol.RegisterRequest{
		NodeID:       "node-1",
		DisplayName:  "Test Node 1",
		EndpointURL:  "http://127.0.0.1:9999",
		PublicKeyPEM: pubPEM,
		Hardware:     hw,
		Version:      "1.0.0",
	})
	resp, err := http.Post(ts.URL+"/api/nodes/register", "application/json", bytes.NewReader(regBody))
	if err != nil {
		t.Fatalf("register POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register status %d", resp.StatusCode)
	}
	var reg protocol.RegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		t.Fatalf("decode register: %v", err)
	}
	if reg.Challenge == nil || reg.TrustCertPEM == "" || reg.CACertPEM == "" {
		t.Fatalf("missing challenge or certs in register response")
	}

	// Solve challenge legitimately.
	proof := antifraud.ComputeProof(*reg.Challenge, hw)
	sig, err := antifraud.SignProof(key, proof)
	if err != nil {
		t.Fatalf("SignProof: %v", err)
	}
	verBody, _ := json.Marshal(protocol.ChallengeSubmission{
		NodeID:      "node-1",
		ChallengeID: reg.Challenge.ID,
		Proof:       proof,
		Signature:   sig,
	})
	vResp, err := http.Post(ts.URL+"/api/nodes/verify", "application/json", bytes.NewReader(verBody))
	if err != nil {
		t.Fatalf("verify POST: %v", err)
	}
	defer vResp.Body.Close()
	var verdict protocol.ChallengeVerdict
	if err := json.NewDecoder(vResp.Body).Decode(&verdict); err != nil {
		t.Fatalf("decode verdict: %v", err)
	}
	if verdict.TrustScore == 0 {
		t.Fatalf("expected non-zero trust score, got %+v", verdict)
	}

	// Verify admin cert list and renewal work.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/admin/certs/renew-server", nil)
	req.Header.Set("Authorization", "Bearer "+srv.AdminToken())
	cResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("renew-server: %v", err)
	}
	defer cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("renew-server status %d", cResp.StatusCode)
	}
}

func TestMultiNodeClusterInference(t *testing.T) {
	dir := t.TempDir()
	srv, err := coordinator.NewServer(coordinator.Config{
		DataDir:    dir,
		Name:       "Cluster Coord",
		PublicSANs: []string{"127.0.0.1"},
		UseTLS:     false,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	const sharedModel = "Qwen/Qwen2.5-1.5B-Instruct-GGUF"

	registerAndVerify := func(nodeID, name, fp, rpcAddr string, cpuCores int, vramMB uint64, gpuUtil, cpuLoad float64) string {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
		pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

		hw := protocol.HardwareInfo{
			Hostname:    name,
			OS:          "windows",
			Arch:        "amd64",
			CPUModel:    "Test CPU " + nodeID,
			CPUCores:    cpuCores,
			CPULoadPct:  cpuLoad,
			RAMTotalMB:  16384,
			RAMFreeMB:   8192,
			TotalVRAMMB: vramMB,
			GPUUtilPct:  gpuUtil,
			GPUs:        []protocol.GPUInfo{{Name: "RTX Test", VRAMMB: vramMB, UtilPct: gpuUtil, Vendor: "NVIDIA"}},
			Fingerprint: fp,
		}
		regBody, _ := json.Marshal(protocol.RegisterRequest{
			NodeID:       nodeID,
			DisplayName:  name,
			RPCAddr:      rpcAddr,
			RPCActive:    rpcAddr != "",
			PublicKeyPEM: pubPEM,
			Hardware:     hw,
			Models:       []protocol.ModelInfo{{ID: sharedModel, Status: "running"}},
			Version:      "1.0.0",
		})
		resp, err := http.Post(ts.URL+"/api/nodes/register", "application/json", bytes.NewReader(regBody))
		if err != nil {
			t.Fatalf("register %s: %v", nodeID, err)
		}
		defer resp.Body.Close()
		var reg protocol.RegisterResponse
		if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
			t.Fatalf("decode reg %s: %v", nodeID, err)
		}

		proof := antifraud.ComputeProof(*reg.Challenge, hw)
		sig, err := antifraud.SignProof(key, proof)
		if err != nil {
			t.Fatalf("SignProof %s: %v", nodeID, err)
		}
		verBody, _ := json.Marshal(protocol.ChallengeSubmission{
			NodeID:      nodeID,
			ChallengeID: reg.Challenge.ID,
			Proof:       proof,
			Signature:   sig,
		})
		vResp, err := http.Post(ts.URL+"/api/nodes/verify", "application/json", bytes.NewReader(verBody))
		if err != nil {
			t.Fatalf("verify %s: %v", nodeID, err)
		}
		_ = vResp.Body.Close()

		hbBody, _ := json.Marshal(protocol.HeartbeatRequest{
			NodeID:      nodeID,
			RPCAddr:     rpcAddr,
			RPCActive:   rpcAddr != "",
			Hardware:    hw,
			Models:      []protocol.ModelInfo{{ID: sharedModel, Status: "running"}},
			ActiveModel: sharedModel,
		})
		hbReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/nodes/heartbeat", bytes.NewReader(hbBody))
		hbReq.Header.Set("Content-Type", "application/json")
		hbReq.Header.Set("Authorization", "Bearer "+reg.Token)
		hbResp, err := http.DefaultClient.Do(hbReq)
		if err != nil {
			t.Fatalf("heartbeat %s: %v", nodeID, err)
		}
		_ = hbResp.Body.Close()
		return reg.Token
	}

	tok1 := registerAndVerify("node-a", "PC-A", "fp-cluster-a", "127.0.0.1:50052", 8, 8192, 42.5, 25.0)
	tok2 := registerAndVerify("node-b", "PC-B", "fp-cluster-b", "127.0.0.1:50053", 12, 12288, 61.0, 48.0)

	// Verify /api/cluster aggregates both nodes running the same model.
	cResp, err := http.Get(ts.URL + "/api/cluster?model=" + sharedModel)
	if err != nil {
		t.Fatalf("GET /api/cluster: %v", err)
	}
	defer cResp.Body.Close()
	var cl struct {
		Clusters []struct {
			ModelID     string  `json:"model_id"`
			NodesOnline int     `json:"nodes_online"`
			TotalCPU    int     `json:"total_cpu_cores"`
			TotalVRAMGB float64 `json:"total_vram_gb"`
		} `json:"clusters"`
	}
	if err := json.NewDecoder(cResp.Body).Decode(&cl); err != nil {
		t.Fatalf("decode cluster: %v", err)
	}
	if len(cl.Clusters) != 1 || cl.Clusters[0].NodesOnline != 2 || cl.Clusters[0].TotalCPU != 20 || cl.Clusters[0].TotalVRAMGB != 20 {
		t.Fatalf("unexpected cluster summary: %+v", cl.Clusters)
	}

	// Verify /api/rpc/workers excludes self.
	wResp, err := http.Get(ts.URL + "/api/rpc/workers?exclude=node-a")
	if err != nil {
		t.Fatalf("GET /api/rpc/workers: %v", err)
	}
	defer wResp.Body.Close()
	var wk struct {
		Count   int    `json:"count"`
		RPCList string `json:"rpc_list"`
	}
	if err := json.NewDecoder(wResp.Body).Decode(&wk); err != nil {
		t.Fatalf("decode workers: %v", err)
	}
	if wk.Count != 1 || wk.RPCList != "127.0.0.1:50053" {
		t.Fatalf("unexpected rpc workers: %+v", wk)
	}

	// Spin up two NAT'd worker pollers that answer routed jobs.
	stopPoll := make(chan struct{})
	var wg sync.WaitGroup
	var servedMu sync.Mutex
	served := map[string]int{}

	startPoller := func(nodeID, token string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopPoll:
					return
				default:
				}
				pBody, _ := json.Marshal(map[string]string{"node_id": nodeID})
				pReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/nodes/jobs/poll", bytes.NewReader(pBody))
				pReq.Header.Set("Content-Type", "application/json")
				pReq.Header.Set("Authorization", "Bearer "+token)
				pResp, err := http.DefaultClient.Do(pReq)
				if err != nil || pResp.StatusCode != http.StatusOK {
					if pResp != nil {
						_ = pResp.Body.Close()
					}
					continue
				}
				var job protocol.InferenceJob
				err = json.NewDecoder(pResp.Body).Decode(&job)
				_ = pResp.Body.Close()
				if err != nil || job.ID == "" {
					continue
				}
				servedMu.Lock()
				served[nodeID]++
				servedMu.Unlock()

				resPayload, _ := json.Marshal(map[string]any{
					"id":      "chatcmpl-test",
					"model":   sharedModel,
					"choices": []map[string]any{{"index": 0, "message": map[string]string{"role": "assistant", "content": "ok from " + nodeID}}},
				})
				rBody, _ := json.Marshal(protocol.InferenceJobResult{
					JobID:       job.ID,
					StatusCode:  200,
					ContentType: "application/json",
					Body:        string(resPayload),
				})
				rReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/nodes/jobs/"+job.ID+"/result", bytes.NewReader(rBody))
				rReq.Header.Set("Content-Type", "application/json")
				rReq.Header.Set("Authorization", "Bearer "+token)
				if rResp, err := http.DefaultClient.Do(rReq); err == nil {
					_ = rResp.Body.Close()
				}
			}
		}()
	}
	startPoller("node-a", tok1)
	startPoller("node-b", tok2)

	// Send 2 routed inference requests through coordinator.
	for i := 0; i < 2; i++ {
		reqBody, _ := json.Marshal(map[string]any{
			"model":    sharedModel,
			"messages": []map[string]string{{"role": "user", "content": "hi"}},
		})
		resp, err := http.Post(ts.URL+"/v1/chat/completions", "application/json", bytes.NewReader(reqBody))
		if err != nil {
			t.Fatalf("chat %d: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("chat %d status %d", i, resp.StatusCode)
		}
	}
	close(stopPoll)

	servedMu.Lock()
	total := served["node-a"] + served["node-b"]
	servedMu.Unlock()
	if total != 2 {
		t.Fatalf("expected 2 served jobs across cluster, got %+v", served)
	}
}
