// Package lan provides zero-config UDP broadcast discovery for MeowNet nodes
// on the same local network so llama.cpp --rpc runs over direct TCP (<1 ms RTT)
// without needing a coordinator relay.
package lan

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	// DefaultPort avoids collisions with common discovery ports (45890/45891).
	DefaultPort       = 45892
	broadcastInterval = 3 * time.Second
	peerTTL           = 15 * time.Second
	maxPacketBytes    = 2048
)

// Peer describes a discovered MeowNet node on the local network.
type Peer struct {
	NodeID      string    `json:"node_id"`
	DisplayName string    `json:"display_name"`
	IP          string    `json:"ip"`
	HTTPPort    int       `json:"http_port"`
	RPCPort     int       `json:"rpc_port"`
	RPCActive   bool      `json:"rpc_active"`
	CPUCores    int       `json:"cpu_cores"`
	RAMTotalMB  uint64    `json:"ram_total_mb"`
	VRAMTotalMB uint64    `json:"vram_total_mb"`
	ActiveModel string    `json:"active_model,omitempty"`
	LastSeen    time.Time `json:"last_seen"`
}

// Service broadcasts this node's presence and listens for peers on the LAN.
type Service struct {
	selfID    string
	port      int
	stateFn   func() Peer
	mu        sync.RWMutex
	peers     map[string]Peer
	localIP   string
	listening bool
}

// NewService creates a LAN discovery service for selfID.
func NewService(selfID string, port int, stateFn func() Peer) *Service {
	if port <= 0 {
		port = DefaultPort
	}
	return &Service{
		selfID:  selfID,
		port:    port,
		stateFn: stateFn,
		peers:   make(map[string]Peer),
		localIP: LocalIPv4(),
	}
}

// Start runs UDP broadcast and listener loops until ctx is cancelled.
func (s *Service) Start(ctx context.Context) {
	addr := &net.UDPAddr{IP: net.IPv4zero, Port: s.port}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		log.Printf("[lan] discovery disabled (udp :%d busy): %v", s.port, err)
		return
	}
	s.mu.Lock()
	s.listening = true
	s.mu.Unlock()
	log.Printf("[lan] discovery listening on udp :%d (ip=%s)", s.port, s.localIP)

	go func() {
		<-ctx.Done()
		_ = conn.Close()
		s.mu.Lock()
		s.listening = false
		s.mu.Unlock()
	}()

	go s.readLoop(conn)
	go s.broadcastLoop(ctx)
}

// Listening reports whether the UDP discovery socket is active.
func (s *Service) Listening() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listening
}

// LocalIP returns the node's preferred LAN IPv4 address.
func (s *Service) LocalIP() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.localIP
}

// ListPeers returns currently active LAN peers sorted by display name.
func (s *Service) ListPeers() []Peer {
	s.mu.Lock()
	s.pruneLocked(time.Now().UTC())
	out := make([]Peer, 0, len(s.peers))
	for _, p := range s.peers {
		out = append(out, p)
	}
	s.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].DisplayName != out[j].DisplayName {
			return out[i].DisplayName < out[j].DisplayName
		}
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

// RPCAddrs returns direct IP:RPCPort addresses of active LAN peers running ggml-rpc-server.
func (s *Service) RPCAddrs() []string {
	peers := s.ListPeers()
	addrs := make([]string, 0, len(peers))
	for _, p := range peers {
		if !p.RPCActive || p.IP == "" || p.RPCPort <= 0 {
			continue
		}
		addrs = append(addrs, net.JoinHostPort(p.IP, strconv.Itoa(p.RPCPort)))
	}
	return addrs
}

func (s *Service) readLoop(conn *net.UDPConn) {
	buf := make([]byte, maxPacketBytes)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if src == nil || src.IP == nil {
			continue
		}
		s.handlePacket(buf[:n], src.IP.String(), time.Now().UTC())
	}
}

func (s *Service) handlePacket(data []byte, srcIP string, now time.Time) {
	var p Peer
	if err := json.Unmarshal(data, &p); err != nil {
		return
	}
	if p.NodeID == "" || p.NodeID == s.selfID {
		return
	}
	if srcIP != "" && srcIP != "0.0.0.0" {
		p.IP = srcIP
	}
	p.LastSeen = now

	s.mu.Lock()
	s.pruneLocked(now)
	s.peers[p.NodeID] = p
	s.mu.Unlock()
}

func (s *Service) pruneLocked(now time.Time) {
	for id, p := range s.peers {
		if now.Sub(p.LastSeen) > peerTTL {
			delete(s.peers, id)
		}
	}
}

func (s *Service) broadcastLoop(ctx context.Context) {
	s.sendBeacon()
	ticker := time.NewTicker(broadcastInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sendBeacon()
		}
	}
}

func (s *Service) sendBeacon() {
	if s.stateFn == nil {
		return
	}
	p := s.stateFn()
	p.NodeID = s.selfID
	p.LastSeen = time.Now().UTC()
	payload, err := json.Marshal(p)
	if err != nil || len(payload) > maxPacketBytes {
		return
	}

	targets := broadcastTargets()
	for _, ip := range targets {
		conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: s.port})
		if err != nil {
			continue
		}
		_, _ = conn.Write(payload)
		_ = conn.Close()
	}
}

func broadcastTargets() []net.IP {
	seen := map[string]bool{"255.255.255.255": true}
	out := []net.IP{net.IPv4bcast}

	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || len(ipNet.Mask) != 4 {
				continue
			}
			bcast := net.IPv4(
				ip4[0]|^ipNet.Mask[0],
				ip4[1]|^ipNet.Mask[1],
				ip4[2]|^ipNet.Mask[2],
				ip4[3]|^ipNet.Mask[3],
			)
			key := bcast.String()
			if !seen[key] {
				seen[key] = true
				out = append(out, bcast)
			}
		}
	}
	return out
}

// LocalIPv4 returns the best non-loopback IPv4 address for LAN communication.
func LocalIPv4() string {
	// Prefer the route chosen by the OS (no packets actually sent on UDP dial).
	if conn, err := net.Dial("udp4", "8.8.8.8:80"); err == nil {
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil {
			_ = conn.Close()
			if ip4 := addr.IP.To4(); ip4 != nil {
				return ip4.String()
			}
		}
		_ = conn.Close()
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "127.0.0.1"
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if ip4 := ipNet.IP.To4(); ip4 != nil {
					return ip4.String()
				}
			}
		}
	}
	return "127.0.0.1"
}
