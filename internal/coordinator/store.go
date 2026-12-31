package coordinator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"meownet/internal/protocol"
)

const maxAuditEvents = 500

type persistedState struct {
	Nodes       map[string]*protocol.NodeRecord `json:"nodes"`
	TokenHashes map[string]string               `json:"token_hashes,omitempty"`
	Audit       []protocol.AuditEvent           `json:"audit"`
}

// Store persists coordinator node records and security audit events to disk.
type Store struct {
	mu    sync.RWMutex
	path  string
	state persistedState
}

// NewStore opens or initializes the coordinator state file.
func NewStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		path: filepath.Join(dataDir, "state.json"),
		state: persistedState{
			Nodes:       make(map[string]*protocol.NodeRecord),
			TokenHashes: make(map[string]string),
			Audit:       make([]protocol.AuditEvent, 0),
		},
	}
	if data, err := os.ReadFile(s.path); err == nil {
		if err := json.Unmarshal(data, &s.state); err == nil {
			if s.state.Nodes == nil {
				s.state.Nodes = make(map[string]*protocol.NodeRecord)
			}
			if s.state.TokenHashes == nil {
				s.state.TokenHashes = make(map[string]string)
			}
			for id, n := range s.state.Nodes {
				if h, ok := s.state.TokenHashes[id]; ok && h != "" {
					n.TokenHash = h
				}
			}
		}
	}
	return s, nil
}

// PutNode inserts or updates a node record and persists state.
func (s *Store) PutNode(n *protocol.NodeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *n
	s.state.Nodes[n.NodeID] = &cp
	if s.state.TokenHashes == nil {
		s.state.TokenHashes = make(map[string]string)
	}
	if n.TokenHash != "" {
		s.state.TokenHashes[n.NodeID] = n.TokenHash
	}
	return s.saveLocked()
}

// GetNode returns a copy of a node record by ID.
func (s *Store) GetNode(id string) (*protocol.NodeRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.state.Nodes[id]
	if !ok {
		return nil, false
	}
	cp := *n
	return &cp, true
}

// ListNodes returns copies of all node records.
func (s *Store) ListNodes() []protocol.NodeRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]protocol.NodeRecord, 0, len(s.state.Nodes))
	for _, n := range s.state.Nodes {
		out = append(out, *n)
	}
	return out
}

// AppendAudit appends an audit event and caps history length.
func (s *Store) AppendAudit(level, eventType, nodeID, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev := protocol.AuditEvent{
		Time:    time.Now().UTC(),
		Level:   level,
		Type:    eventType,
		NodeID:  nodeID,
		Message: msg,
	}
	s.state.Audit = append([]protocol.AuditEvent{ev}, s.state.Audit...)
	if len(s.state.Audit) > maxAuditEvents {
		s.state.Audit = s.state.Audit[:maxAuditEvents]
	}
	_ = s.saveLocked()
}

// ListAudit returns recent audit events.
func (s *Store) ListAudit(limit int) []protocol.AuditEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.state.Audit) {
		limit = len(s.state.Audit)
	}
	out := make([]protocol.AuditEvent, limit)
	copy(out, s.state.Audit[:limit])
	return out
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
