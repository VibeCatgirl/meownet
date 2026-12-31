package lan

import (
	"encoding/json"
	"testing"
	"time"
)

func TestHandlePacketAndRPCAddrs(t *testing.T) {
	svc := NewService("node-self", DefaultPort, nil)
	now := time.Now().UTC()

	// Self beacon must be ignored.
	selfData, _ := json.Marshal(Peer{NodeID: "node-self", DisplayName: "Self", RPCPort: 50052, RPCActive: true})
	svc.handlePacket(selfData, "192.168.1.10", now)
	if len(svc.ListPeers()) != 0 {
		t.Fatalf("expected self peer to be ignored")
	}

	// Valid peer with active RPC.
	peerData, _ := json.Marshal(Peer{NodeID: "node-peer", DisplayName: "PC-2", RPCPort: 50052, RPCActive: true, CPUCores: 8})
	svc.handlePacket(peerData, "192.168.1.25", now)
	peers := svc.ListPeers()
	if len(peers) != 1 || peers[0].IP != "192.168.1.25" {
		t.Fatalf("unexpected peers: %+v", peers)
	}
	addrs := svc.RPCAddrs()
	if len(addrs) != 1 || addrs[0] != "192.168.1.25:50052" {
		t.Fatalf("unexpected RPCAddrs: %+v", addrs)
	}

	// Stale peer must be pruned.
	svc.handlePacket(peerData, "192.168.1.25", now.Add(-peerTTL-time.Second))
	if len(svc.ListPeers()) != 0 {
		t.Fatalf("expected stale peer to be pruned")
	}
}
