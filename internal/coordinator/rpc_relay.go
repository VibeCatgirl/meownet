package coordinator

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

const relayReadyByte byte = 0x01

var (
	relayBytesTotal    atomic.Int64
	relayActiveTunnels atomic.Int64
)

// RelayStats returns live TCP relay traffic and tunnel counts.
func (s *Server) RelayStats() (standby int, active int64, bytesTotal int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, list := range s.relayWaiters {
		standby += len(list)
	}
	return standby, relayActiveTunnels.Load(), relayBytesTotal.Load()
}

type relayWaiter struct {
	nodeID string
	conn   net.Conn
	br     *bufio.Reader
	ch     chan net.Conn
}

func (s *Server) registerRelayRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/rpc/relay/worker", s.handleRPCRelayWorker)
	mux.HandleFunc("GET /api/rpc/relay/dial", s.handleRPCRelayDial)
}

func (s *Server) handleRPCRelayWorker(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "node_id required")
		return
	}
	node, ok := s.store.GetNode(nodeID)
	if !ok || node.Status == "banned" {
		writeError(w, http.StatusForbidden, "node unavailable")
		return
	}
	if !s.verifyNodeToken(r, node) {
		writeError(w, http.StatusUnauthorized, "invalid node token")
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		writeError(w, http.StatusInternalServerError, "hijacking not supported")
		return
	}
	conn, br, err := hj.Hijack()
	if err != nil {
		return
	}
	// Send minimal raw upgrade acknowledgement (zero framing overhead afterwards).
	if _, err := conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: meownet-rpc\r\nConnection: Upgrade\r\n\r\n")); err != nil {
		_ = conn.Close()
		return
	}
	setRelayKeepAlive(conn)

	waiter := &relayWaiter{
		nodeID: nodeID,
		conn:   conn,
		br:     br.Reader,
		ch:     make(chan net.Conn, 1),
	}

	s.mu.Lock()
	if s.relayWaiters == nil {
		s.relayWaiters = make(map[string][]*relayWaiter)
	}
	// Cap standby streams per node to avoid leaking descriptors.
	if len(s.relayWaiters[nodeID]) >= 4 {
		old := s.relayWaiters[nodeID][0]
		s.relayWaiters[nodeID] = s.relayWaiters[nodeID][1:]
		_ = old.conn.Close()
	}
	s.relayWaiters[nodeID] = append(s.relayWaiters[nodeID], waiter)
	s.mu.Unlock()

	// Wait quietly until paired with a master dialer or disconnected.
	timer := time.NewTimer(10 * time.Minute)
	defer timer.Stop()
	select {
	case peer := <-waiter.ch:
		defer conn.Close()
		defer peer.Close()
		spliceRaw(conn, br.Reader, peer, nil)
	case <-timer.C:
		s.removeRelayWaiter(nodeID, waiter)
		_ = conn.Close()
	case <-r.Context().Done():
		s.removeRelayWaiter(nodeID, waiter)
		_ = conn.Close()
	}
}

func (s *Server) handleRPCRelayDial(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	callerID := strings.TrimSpace(r.URL.Query().Get("caller_id"))
	if nodeID == "" || callerID == "" {
		writeError(w, http.StatusBadRequest, "node_id and caller_id required")
		return
	}
	caller, ok := s.store.GetNode(callerID)
	if !ok || caller.Status == "banned" {
		writeError(w, http.StatusForbidden, "caller node unavailable")
		return
	}
	if !s.verifyNodeToken(r, caller) {
		writeError(w, http.StatusUnauthorized, "invalid caller node token")
		return
	}
	waiter := s.popRelayWaiter(nodeID)
	if waiter == nil {
		writeError(w, http.StatusServiceUnavailable, "no standby rpc relay worker for node")
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = waiter.conn.Close()
		writeError(w, http.StatusInternalServerError, "hijacking not supported")
		return
	}
	conn, br, err := hj.Hijack()
	if err != nil {
		_ = waiter.conn.Close()
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: meownet-rpc\r\nConnection: Upgrade\r\n\r\n")); err != nil {
		_ = waiter.conn.Close()
		_ = conn.Close()
		return
	}
	setRelayKeepAlive(conn)

	// Send single 0x01 pairing byte to both ends so they begin raw TCP relay.
	if _, err := waiter.conn.Write([]byte{relayReadyByte}); err != nil {
		_ = waiter.conn.Close()
		_ = conn.Close()
		return
	}
	if _, err := conn.Write([]byte{relayReadyByte}); err != nil {
		_ = waiter.conn.Close()
		_ = conn.Close()
		return
	}

	// Hand master conn to the worker goroutine to splice bidirectionally.
	select {
	case waiter.ch <- conn:
	default:
		_ = waiter.conn.Close()
		_ = conn.Close()
	}
	_ = br
}

func (s *Server) popRelayWaiter(nodeID string) *relayWaiter {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.relayWaiters[nodeID]
	if len(list) == 0 {
		return nil
	}
	w := list[0]
	s.relayWaiters[nodeID] = list[1:]
	return w
}

func (s *Server) removeRelayWaiter(nodeID string, target *relayWaiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.relayWaiters[nodeID]
	for i, w := range list {
		if w == target {
			s.relayWaiters[nodeID] = append(list[:i], list[i+1:]...)
			return
		}
	}
}

func setRelayKeepAlive(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(60 * time.Second)
	}
	if tlsc, ok := conn.(*tls.Conn); ok {
		if tc, ok := tlsc.NetConn().(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(60 * time.Second)
		}
	}
}

func spliceRaw(a net.Conn, abr *bufio.Reader, b net.Conn, bbr *bufio.Reader) {
	relayActiveTunnels.Add(1)
	defer relayActiveTunnels.Add(-1)

	done := make(chan struct{}, 2)
	copyOne := func(dst net.Conn, src io.Reader) {
		buf := make([]byte, 64*1024)
		n, _ := io.CopyBuffer(dst, src, buf)
		relayBytesTotal.Add(n)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	var srcA io.Reader = a
	if abr != nil && abr.Buffered() > 0 {
		srcA = io.MultiReader(abr, a)
	}
	var srcB io.Reader = b
	if bbr != nil && bbr.Buffered() > 0 {
		srcB = io.MultiReader(bbr, b)
	}
	go copyOne(b, srcA)
	go copyOne(a, srcB)
	<-done
}
