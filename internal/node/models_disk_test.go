package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"meownet/internal/protocol"
	"meownet/internal/runtime"
)

func newTestApp(t *testing.T) (*App, string) {
	t.Helper()
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	modelsDir := filepath.Join(base, "models")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(modelsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	app := &App{
		cfg: Config{
			DataDir:        dataDir,
			DefaultSaveDir: modelsDir,
		},
		rt: runtime.NewManager(),
		state: nodeState{
			DefaultSaveDir: modelsDir,
		},
	}
	return app, modelsDir
}

func TestListAndDeleteDiskModels(t *testing.T) {
	app, modelsDir := newTestApp(t)

	ggufPath := filepath.Join(modelsDir, "tiny.gguf")
	if err := os.WriteFile(ggufPath, []byte("12345678"), 0o644); err != nil {
		t.Fatal(err)
	}
	ignoredPath := filepath.Join(modelsDir, "notes.txt")
	if err := os.WriteFile(ignoredPath, []byte("ignore"), 0o644); err != nil {
		t.Fatal(err)
	}
	app.state.Models = []protocol.ModelInfo{
		{ID: "tiny", LocalPath: ggufPath, Format: "gguf", Status: "ready"},
	}

	// List
	rec := httptest.NewRecorder()
	app.handleListDiskModels(rec, httptest.NewRequest(http.MethodGet, "/api/models/disk", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		TotalBytes int64            `json:"total_bytes"`
		Entries    []diskModelEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Entries) != 1 {
		t.Fatalf("expected 1 gguf entry, got %d: %+v", len(listResp.Entries), listResp.Entries)
	}
	if listResp.TotalBytes != 8 {
		t.Fatalf("expected total_bytes=8, got %d", listResp.TotalBytes)
	}

	// Refuse root folder deletion
	body, _ := json.Marshal(map[string]string{"path": modelsDir})
	rec = httptest.NewRecorder()
	app.handleDeleteDiskModel(rec, httptest.NewRequest(http.MethodDelete, "/api/models/disk", bytes.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("root delete status = %d, want 400", rec.Code)
	}

	// Refuse outside folder deletion
	outside := filepath.Join(filepath.Dir(modelsDir), "secret.txt")
	_ = os.WriteFile(outside, []byte("nope"), 0o644)
	body, _ = json.Marshal(map[string]string{"path": outside})
	rec = httptest.NewRecorder()
	app.handleDeleteDiskModel(rec, httptest.NewRequest(http.MethodDelete, "/api/models/disk", bytes.NewReader(body)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("outside delete status = %d, want 403", rec.Code)
	}

	// Delete single gguf file and ensure tracked state is cleaned up
	body, _ = json.Marshal(map[string]string{"path": ggufPath})
	rec = httptest.NewRecorder()
	app.handleDeleteDiskModel(rec, httptest.NewRequest(http.MethodDelete, "/api/models/disk", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("file delete status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(ggufPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be deleted", ggufPath)
	}
	if len(app.state.Models) != 0 {
		t.Fatalf("expected tracked model to be removed, got %+v", app.state.Models)
	}
}

func TestReconcileModelsWithDiskPrunesMissingAndImportsGGUF(t *testing.T) {
	app, modelsDir := newTestApp(t)
	existing := filepath.Join(modelsDir, "exists.gguf")
	if err := os.WriteFile(existing, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	manual := filepath.Join(modelsDir, "manual-q4_k_m.gguf")
	if err := os.WriteFile(manual, []byte("weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(modelsDir, "gone.gguf")
	app.state.Models = []protocol.ModelInfo{
		{ID: "exists", LocalPath: existing, Format: "gguf", Status: "ready"},
		{ID: "gone", LocalPath: missing, Format: "gguf", Status: "ready"},
	}

	if !app.reconcileModelsWithDisk() {
		t.Fatal("expected reconcileModelsWithDisk to report changes")
	}
	if len(app.state.Models) != 2 {
		t.Fatalf("expected 2 models (exists + manual), got %+v", app.state.Models)
	}
	foundImported := false
	for _, m := range app.state.Models {
		if m.ID == "gone" {
			t.Fatal("expected gone model to be pruned")
		}
		if m.ID == "manual-q4_k_m" && m.Format == "gguf" {
			foundImported = true
		}
	}
	if !foundImported {
		t.Fatalf("expected manual-q4_k_m to be auto-imported, got %+v", app.state.Models)
	}
}
