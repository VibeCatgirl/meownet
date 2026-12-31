package node

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	rpcRelayReadyByte byte = 0x01
	// Keep multiple standby relay slots ready (coordinator caps at 4 per node)
	// so rapid back-to-back llama-server startup probes do not race with 503.
	rpcRelayStandbySlots = 3
)

func (a *App) startRPCRelayWorkerLoop(ctx context.Context) {
	for i := 0; i < rpcRelayStandbySlots; i++ {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				default:
				}
				rpcSt := a.rt.RPCStatus()
				a.mu.RLock()
				connected := a.state.Connected
				coordURL := a.state.CoordinatorURL
				nodeID := a.state.NodeID
				token := a.state.Token
				a.mu.RUnlock()

				if !rpcSt.Running || !connected || coordURL == "" || nodeID == "" || token == "" {
					select {
					case <-ctx.Done():
						return
					case <-time.After(500 * time.Millisecond):
					}
					continue
				}

				localRPCAddr := fmt.Sprintf("127.0.0.1:%d", rpcSt.Port)
				if err := a.serveOneRelayWaiter(ctx, coordURL, nodeID, token, localRPCAddr); err != nil {
					// Coordinator cleanly closes idle standby slots every 10 minutes; reconnect quietly.
					if errors.Is(err, io.EOF) {
						continue
					}
					log.Printf("[node] rpc relay worker retry in 4s: %v", err)
					select {
					case <-ctx.Done():
						return
					case <-time.After(4 * time.Second):
					}
				}
			}
		}()
	}
}

func (a *App) dialRelayUpgrade(coordURL, pathAndQuery, bearerToken string) (net.Conn, *bufio.Reader, error) {
	u, err := url.Parse(coordURL + pathAndQuery)
	if err != nil {
		return nil, nil, err
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	var conn net.Conn
	if u.Scheme == "https" {
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		insecure := true
		caPath := filepath.Join(a.cfg.DataDir, "ca.crt")
		if pemData, readErr := os.ReadFile(caPath); readErr == nil && pool.AppendCertsFromPEM(pemData) {
			insecure = false
		}
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", host, &tls.Config{
			RootCAs:            pool,
			InsecureSkipVerify: insecure, // only before coordinator CA cert is downloaded
		})
	} else {
		conn, err = net.DialTimeout("tcp", host, 10*time.Second)
	}
	if err != nil {
		return nil, nil, err
	}

	req := &http.Request{
		Method: http.MethodGet,
		URL:    u,
		Host:   u.Host,
		Header: http.Header{
			"Connection": {"Upgrade"},
			"Upgrade":    {"meownet-rpc"},
		},
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("relay upgrade status %d", resp.StatusCode)
	}
	return conn, br, nil
}

func (a *App) serveOneRelayWaiter(ctx context.Context, coordURL, nodeID, token, localRPCAddr string) error {
	path := "/api/rpc/relay/worker?node_id=" + url.QueryEscape(nodeID)
	conn, br, err := a.dialRelayUpgrade(coordURL, path, token)
	if err != nil {
		return err
	}
	// Wait quietly for pairing byte (0x01). Zero idle bandwidth!
	sig, err := br.ReadByte()
	if err != nil {
		_ = conn.Close()
		return err
	}
	if sig != rpcRelayReadyByte {
		_ = conn.Close()
		return fmt.Errorf("unexpected relay signal 0x%x", sig)
	}

	// Immediately dial local ggml-rpc-server and splice in background
	// so the caller loop opens the next standby slot right away.
	localConn, err := net.DialTimeout("tcp", localRPCAddr, 5*time.Second)
	if err != nil {
		_ = conn.Close()
		return err
	}
	go spliceNodeConn(conn, br, localConn)
	log.Printf("[node] rpc relay tunnel established -> %s", localRPCAddr)
	return nil
}

// resolveRPCWorkersWithRelay checks direct LAN peers first (<1 ms RTT, no coordinator needed),
// then coordinator RPC workers via direct TCP, and falls back to the coordinator relay when allowRelay is true.
func (a *App) resolveRPCWorkersWithRelay(ctx context.Context, allowRelay bool) []string {
	a.stopRelayListeners()

	seen := make(map[string]bool)
	addrs := make([]string, 0)
	addAddr := func(addr string) {
		if addr == "" || seen[addr] {
			return
		}
		seen[addr] = true
		addrs = append(addrs, addr)
	}

	// 1. Direct LAN peers (zero coordinator traffic, works completely offline).
	if a.lan != nil {
		for _, addr := range a.lan.RPCAddrs() {
			if c, err := net.DialTimeout("tcp", addr, 400*time.Millisecond); err == nil {
				_ = c.Close()
				addAddr(addr)
				log.Printf("[node] using direct LAN rpc worker %s", addr)
			}
		}
	}

	a.mu.RLock()
	coordURL := a.state.CoordinatorURL
	connected := a.state.Connected
	selfID := a.state.NodeID
	selfToken := a.state.Token
	a.mu.RUnlock()
	if !connected || coordURL == "" {
		return addrs
	}

	target := coordURL + "/api/rpc/workers?exclude=" + url.QueryEscape(selfID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return addrs
	}
	resp, err := a.coordClient().Do(req)
	if err != nil {
		return addrs
	}
	defer resp.Body.Close()

	var body struct {
		Workers []struct {
			NodeID  string `json:"node_id"`
			RPCAddr string `json:"rpc_addr"`
		} `json:"workers"`
	}
	if err := readJSONBody(resp, &body); err != nil {
		return addrs
	}

	for _, wk := range body.Workers {
		if seen[wk.RPCAddr] {
			continue
		}
		// 2. Direct TCP via coordinator-advertised address.
		if wk.RPCAddr != "" {
			if c, err := net.DialTimeout("tcp", wk.RPCAddr, 500*time.Millisecond); err == nil {
				_ = c.Close()
				addAddr(wk.RPCAddr)
				continue
			}
		}
		if !allowRelay {
			continue
		}
		// 3. Fallback: lightweight local TCP listener tunneled through coordinator.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		a.mu.Lock()
		a.relayListeners = append(a.relayListeners, ln)
		a.mu.Unlock()
		workerID := wk.NodeID
		go func(l net.Listener, targetNode string) {
			for {
				localConn, err := l.Accept()
				if err != nil {
					return
				}
				go func(lc net.Conn) {
					dialPath := "/api/rpc/relay/dial?node_id=" + url.QueryEscape(targetNode) + "&caller_id=" + url.QueryEscape(selfID)
					rConn, rBr, err := a.dialRelayUpgrade(coordURL, dialPath, selfToken)
					if err != nil {
						_ = lc.Close()
						return
					}
					if b, err := rBr.ReadByte(); err != nil || b != rpcRelayReadyByte {
						_ = rConn.Close()
						_ = lc.Close()
						return
					}
					spliceNodeConn(rConn, rBr, lc)
				}(localConn)
			}
		}(ln, workerID)
		addAddr(ln.Addr().String())
		log.Printf("[node] rpc relay listener %s -> node %s", ln.Addr().String(), workerID)
	}
	return addrs
}

func (a *App) stopRelayListeners() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, ln := range a.relayListeners {
		_ = ln.Close()
	}
	a.relayListeners = nil
}

func spliceNodeConn(a net.Conn, abr *bufio.Reader, b net.Conn) {
	defer a.Close()
	defer b.Close()
	done := make(chan struct{}, 2)
	copyOne := func(dst net.Conn, src io.Reader) {
		buf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(dst, src, buf)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	var srcA io.Reader = a
	if abr != nil && abr.Buffered() > 0 {
		srcA = io.MultiReader(abr, a)
	}
	go copyOne(b, srcA)
	go copyOne(a, b)
	<-done
}
