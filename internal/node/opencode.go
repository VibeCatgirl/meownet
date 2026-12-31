package node

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func openCodeConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "opencode", "opencode.json"), nil
}

func (a *App) handleOpenCodeStatus(w http.ResponseWriter, _ *http.Request) {
	cfgPath, err := openCodeConfigPath()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false, "error": err.Error()})
		return
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false, "path": cfgPath})
		return
	}
	raw = trimUTF8BOM(raw)
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false, "path": cfgPath, "error": err.Error()})
		return
	}
	providers, _ := cfg["provider"].(map[string]any)
	_, hasMeowNet := providers["meownet"]
	writeJSON(w, http.StatusOK, map[string]any{
		"configured": hasMeowNet,
		"path":       cfgPath,
	})
}

func (a *App) isOpenCodeConfigured() bool {
	cfgPath, err := openCodeConfigPath()
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return false
	}
	var cfg map[string]any
	if err := json.Unmarshal(trimUTF8BOM(raw), &cfg); err != nil {
		return false
	}
	providers, _ := cfg["provider"].(map[string]any)
	_, ok := providers["meownet"]
	return ok
}

// syncOpenCodeIfConfigured silently updates the existing meownet provider entry
// in OpenCode's config whenever models or adaptive context size change.
func (a *App) syncOpenCodeIfConfigured() {
	if !a.isOpenCodeConfigured() {
		return
	}
	_, _, _, _ = a.syncOpenCodeConfig("local")
}

func (a *App) handleOpenCodeIntegrate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"` // "local" (default) or "coordinator"
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	cfgPath, baseURL, count, err := a.syncOpenCodeConfig(req.Mode)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"path":     cfgPath,
		"base_url": baseURL,
		"models":   count,
	})
}

func (a *App) syncOpenCodeConfig(mode string) (cfgPath, baseURL string, modelCount int, err error) {
	cfgPath, err = openCodeConfigPath()
	if err != nil {
		return "", "", 0, err
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		return "", "", 0, err
	}

	cfg := map[string]any{}
	if existing, readErr := os.ReadFile(cfgPath); readErr == nil && len(existing) > 0 {
		// Keep a one-time backup before modifying the user's OpenCode config.
		bakPath := cfgPath + ".bak-meownet"
		if _, statErr := os.Stat(bakPath); os.IsNotExist(statErr) {
			_ = os.WriteFile(bakPath, existing, 0o644)
		}
		if err := json.Unmarshal(trimUTF8BOM(existing), &cfg); err != nil {
			return "", "", 0, fmt.Errorf("не удалось разобрать %s: %w", cfgPath, err)
		}
	}

	a.mu.RLock()
	models := make([]string, 0, len(a.state.Models))
	for _, m := range a.state.Models {
		if m.ID != "" {
			models = append(models, m.ID)
		}
	}
	coordURL := strings.TrimRight(a.state.CoordinatorURL, "/")
	connected := a.state.Connected
	a.mu.RUnlock()

	rt := a.rt.Status()
	listenAddr := a.cfg.ListenAddr
	if strings.HasPrefix(listenAddr, ":") {
		listenAddr = "127.0.0.1" + listenAddr
	}
	baseURL = "http://" + listenAddr + "/v1"
	if mode == "coordinator" && connected && coordURL != "" {
		baseURL = coordURL + "/v1"
	}

	ctxLimit := rt.ContextSize
	if ctxLimit <= 0 {
		ctxLimit = 16384
	}
	modelEntries := map[string]any{}
	modelLimit := map[string]any{"context": ctxLimit, "output": 4096}
	if rt.Running && rt.ModelID != "" {
		modelEntries[rt.ModelID] = map[string]any{"name": rt.ModelID, "limit": modelLimit}
	}
	for _, id := range models {
		modelEntries[id] = map[string]any{"name": id, "limit": modelLimit}
	}
	if len(modelEntries) == 0 {
		modelEntries["meownet-default"] = map[string]any{"name": "MeowNet Default", "limit": modelLimit}
	}

	providers, ok := cfg["provider"].(map[string]any)
	if !ok || providers == nil {
		providers = map[string]any{}
	}
	providers["meownet"] = map[string]any{
		"npm":  "@ai-sdk/openai-compatible",
		"name": "MeowNet",
		"options": map[string]any{
			"baseURL": baseURL,
			"apiKey":  "meownet",
		},
		"models": modelEntries,
	}
	cfg["provider"] = providers

	defaultModel := ""
	if rt.Running && rt.ModelID != "" {
		defaultModel = rt.ModelID
	} else if len(models) > 0 {
		defaultModel = models[0]
	} else {
		defaultModel = "meownet-default"
	}
	cfg["model"] = "meownet/" + defaultModel

	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", "", 0, err
	}
	if err := os.WriteFile(cfgPath, append(out, '\n'), 0o644); err != nil {
		return "", "", 0, err
	}
	return cfgPath, baseURL, len(modelEntries), nil
}

func trimUTF8BOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}
