package coordinator

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"meownet/internal/antifraud"
	"meownet/internal/protocol"
)

func TestResolveRPCAddr(t *testing.T) {
	tests := []struct {
		raw      string
		fallback string
		want     string
	}{
		{"", "10.0.0.5", ""},
		{":50052", "10.0.0.5", "10.0.0.5:50052"},
		{":50052", "::1", "[::1]:50052"},
		{"192.168.1.10:50052", "10.0.0.5", "192.168.1.10:50052"},
		{" [::1]:50052 ", "10.0.0.5", "[::1]:50052"},
	}
	for _, tc := range tests {
		got := resolveRPCAddr(tc.raw, tc.fallback)
		if got != tc.want {
			t.Errorf("resolveRPCAddr(%q, %q) = %q, want %q", tc.raw, tc.fallback, got, tc.want)
		}
	}
}

func registerTestNode(t *testing.T, baseURL, nodeID, fp string, models []protocol.ModelInfo, activeModel string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	hw := protocol.HardwareInfo{
		Hostname:    nodeID,
		OS:          "windows",
		Arch:        "amd64",
		CPUModel:    "Test CPU",
		CPUCores:    4,
		RAMTotalMB:  16384,
		RAMFreeMB:   8192,
		Fingerprint: fp,
	}
	regBody, _ := json.Marshal(protocol.RegisterRequest{
		NodeID:       nodeID,
		DisplayName:  nodeID,
		PublicKeyPEM: pubPEM,
		Hardware:     hw,
		Models:       models,
		Version:      "1.0.0",
	})
	resp, err := http.Post(baseURL+"/api/nodes/register", "application/json", bytes.NewReader(regBody))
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
	vResp, err := http.Post(baseURL+"/api/nodes/verify", "application/json", bytes.NewReader(verBody))
	if err != nil {
		t.Fatalf("verify %s: %v", nodeID, err)
	}
	_ = vResp.Body.Close()

	hbBody, _ := json.Marshal(protocol.HeartbeatRequest{
		NodeID:      nodeID,
		Hardware:    hw,
		Models:      models,
		ActiveModel: activeModel,
	})
	hbReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/nodes/heartbeat", bytes.NewReader(hbBody))
	hbReq.Header.Set("Content-Type", "application/json")
	hbReq.Header.Set("Authorization", "Bearer "+reg.Token)
	hbResp, err := http.DefaultClient.Do(hbReq)
	if err != nil {
		t.Fatalf("heartbeat %s: %v", nodeID, err)
	}
	_ = hbResp.Body.Close()
	return reg.Token
}

func TestActiveModelOnlyV1ModelsAndRouting(t *testing.T) {
	srv, err := NewServer(Config{
		DataDir:    t.TempDir(),
		Name:       "ActiveModel Coord",
		PublicSANs: []string{"127.0.0.1"},
		UseTLS:     false,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	const modelID = "qwen2.5-0.5b-active-only"
	tok := registerTestNode(t, ts.URL, "node-active", "fp-active-only", nil, modelID)

	mResp, err := http.Get(ts.URL + "/v1/models")
	if err != nil {
		t.Fatalf("GET /v1/models: %v", err)
	}
	defer mResp.Body.Close()
	var mList struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(mResp.Body).Decode(&mList); err != nil {
		t.Fatalf("decode /v1/models: %v", err)
	}
	if len(mList.Data) != 1 || mList.Data[0].ID != modelID {
		t.Fatalf("expected /v1/models to contain %q, got %+v", modelID, mList.Data)
	}

	picked := srv.pickNodeForModel(modelID)
	if picked == nil || picked.NodeID != "node-active" {
		t.Fatalf("expected pickNodeForModel(%q) to return node-active, got %+v", modelID, picked)
	}

	// Complete one routed job via reverse tunnel.
	done := make(chan struct{})
	go func() {
		defer close(done)
		pBody, _ := json.Marshal(map[string]string{"node_id": "node-active"})
		pReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/nodes/jobs/poll", bytes.NewReader(pBody))
		pReq.Header.Set("Content-Type", "application/json")
		pReq.Header.Set("Authorization", "Bearer "+tok)
		pResp, err := http.DefaultClient.Do(pReq)
		if err != nil {
			return
		}
		var job protocol.InferenceJob
		_ = json.NewDecoder(pResp.Body).Decode(&job)
		_ = pResp.Body.Close()
		if job.ID == "" {
			return
		}
		rBody, _ := json.Marshal(protocol.InferenceJobResult{
			JobID:       job.ID,
			StatusCode:  http.StatusOK,
			ContentType: "application/json",
			Body:        `{"id":"chatcmpl-1","choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}]}`,
		})
		rReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/nodes/jobs/"+job.ID+"/result", bytes.NewReader(rBody))
		rReq.Header.Set("Content-Type", "application/json")
		rReq.Header.Set("Authorization", "Bearer "+tok)
		if rResp, err := http.DefaultClient.Do(rReq); err == nil {
			_ = rResp.Body.Close()
		}
	}()

	reqBody, _ := json.Marshal(map[string]any{
		"model":    modelID,
		"messages": []map[string]string{{"role": "user", "content": "hi"}},
	})
	resp, err := http.Post(ts.URL+"/v1/chat/completions", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("POST /v1/chat/completions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("chat status %d: %s", resp.StatusCode, string(body))
	}
	<-done
}

func dialUpgrade(t *testing.T, baseURL, path, bearer string) (net.Conn, *bufio.Reader) {
	t.Helper()
	u, err := url.Parse(baseURL + path)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", u.Host, err)
	}
	req := &http.Request{
		Method: http.MethodGet,
		URL:    u,
		Host:   u.Host,
		Header: http.Header{
			"Connection":    {"Upgrade"},
			"Upgrade":       {"meownet-rpc"},
			"Authorization": {"Bearer " + bearer},
		},
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		t.Fatalf("write upgrade req: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read upgrade resp: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		t.Fatalf("upgrade status %d for %s", resp.StatusCode, path)
	}
	return conn, br
}

func TestRPCRelaySpliceMultipleConns(t *testing.T) {
	srv, err := NewServer(Config{
		DataDir:    t.TempDir(),
		Name:       "Relay Test Coord",
		PublicSANs: []string{"127.0.0.1"},
		UseTLS:     false,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	workerTok := registerTestNode(t, ts.URL, "relay-worker", "fp-relay-w", nil, "")
	callerTok := registerTestNode(t, ts.URL, "relay-caller", "fp-relay-c", nil, "")

	const slots = 3
	workerReady := make(chan struct{}, slots)
	var wg sync.WaitGroup
	for i := 0; i < slots; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			conn, br := dialUpgrade(t, ts.URL, "/api/rpc/relay/worker?node_id=relay-worker", workerTok)
			defer conn.Close()
			workerReady <- struct{}{}

			sig, err := br.ReadByte()
			if err != nil || sig != relayReadyByte {
				t.Errorf("worker %d bad ready byte: err=%v sig=0x%x", idx, err, sig)
				return
			}
			buf := make([]byte, 5)
			if _, err := io.ReadFull(br, buf); err != nil {
				t.Errorf("worker %d read: %v", idx, err)
				return
			}
			if _, err := conn.Write(append([]byte("echo:"), buf...)); err != nil {
				t.Errorf("worker %d write: %v", idx, err)
			}
		}(i)
	}

	// Wait until all 3 standby slots are registered on coordinator.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		standby, _, _ := srv.RelayStats()
		if standby == slots {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if standby, _, _ := srv.RelayStats(); standby != slots {
		t.Fatalf("expected %d standby workers, got %d", slots, standby)
	}

	for i := 0; i < slots; i++ {
		cConn, cBr := dialUpgrade(t, ts.URL, "/api/rpc/relay/dial?node_id=relay-worker&caller_id=relay-caller", callerTok)
		sig, err := cBr.ReadByte()
		if err != nil || sig != relayReadyByte {
			_ = cConn.Close()
			t.Fatalf("caller %d bad ready byte: err=%v sig=0x%x", i, err, sig)
		}
		msg := []byte("hello")
		if _, err := cConn.Write(msg); err != nil {
			_ = cConn.Close()
			t.Fatalf("caller %d write: %v", i, err)
		}
		reply := make([]byte, 10)
		if _, err := io.ReadFull(cBr, reply); err != nil {
			_ = cConn.Close()
			t.Fatalf("caller %d read: %v", i, err)
		}
		_ = cConn.Close()
		if string(reply) != "echo:hello" {
			t.Fatalf("caller %d got %q, want %q", i, string(reply), "echo:hello")
		}
	}
	wg.Wait()

	_, _, bytesTotal := srv.RelayStats()
	if bytesTotal <= 0 {
		t.Fatalf("expected positive relay bytes total, got %d", bytesTotal)
	}
}
